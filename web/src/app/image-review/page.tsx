'use client';

import SiteHeader from '../site-header';
import { useEffect, useRef, useState } from 'react';

const MAX_FILE_BYTES = 10 * 1024 * 1024;
const MAX_PIXELS = 40_000_000;
const ACCEPTED_TYPES = new Set(['image/jpeg', 'image/png', 'image/webp', 'image/gif']);

type QrDetection = {
  payload: string;
  bounds: { x: number; y: number; width: number; height: number } | null;
  urlSummary: string | null;
  schemeRisk: string | null;
};

type FileCheck = { code: string; severity: string; detail: string };

type ImageInspection = {
  fileChecks: FileCheck[];
  name: string;
  mime: string;
  bytes: number;
  width: number;
  height: number;
  sha256: string;
  lastModified: string;
  metadataHints: string[];
  elaMean: number | null;
  elaStd: number | null;
  lapMean: number | null;
  flatRatio: number | null;
  elaPreview: string;
  qrPayload: string | null;
  qrDetections: QrDetection[];
  aiSignal: AiSignal;
};

type AiSignal = { band: 'low' | 'elevated' | 'high' | 'unavailable'; score: number | null; version: string | null };

const AI_SIGNAL_LABELS: Record<AiSignal['band'], string> = {
  low: 'Low',
  elevated: 'Elevated',
  high: 'High',
  unavailable: 'Unavailable (image too small to score)',
};

type PixelFinding = { code: string; severity: 'info' | 'low' | 'medium' | 'high'; detail: string };
type PixelReport = {
  findings: PixelFinding[];
  previews: { sampled: string; smooth: string; sampledLabel: string; enhanced: string } | null;
  ocrText: string;
  notes: string[];
};

type RgbaView = { width: number; height: number; pixels: Uint8ClampedArray };
type ScalingResult = { checked: boolean; flagged: boolean; reason?: string; severity?: string | null; candidatesChecked?: number;
  worst?: { width: number; height: number; target: string; methodLabel: string; previewDiff?: number };
  preview?: { width: number; height: number; sampled: Uint8ClampedArray; smooth: Uint8ClampedArray } | null };
type FaintResult = { checked: boolean; flagged: boolean; reason?: string; tiles?: number; enhanced?: RgbaView };
type LsbResult = { checked: boolean; flagged: boolean; reason?: string; estimatedRate?: number; chiSquareP?: number };

const PIXEL_PREVIEW_MAX_PIXELS = 12_600_000; // matches PIXEL_LIMITS.scalingMaxPixels in lib/pixel-tricks.mjs
const PIXEL_FAINT_FALLBACK_PIXELS = 4_000_000;

type OcrWorker = { recognize: (src: string | File | Blob) => Promise<{ data: { text: string } }>; terminate: () => Promise<unknown> };

async function createLocalOcrWorker(): Promise<OcrWorker> {
  const { createWorker } = await import('tesseract.js');
  return (await createWorker('eng', 1, {
    workerPath: '/satark-ocr/worker.min.js',
    corePath: '/satark-ocr/core',
    langPath: '/satark-ocr/lang/4.0.0_best_int',
    gzip: true,
    workerBlobURL: false,
  })) as unknown as OcrWorker;
}

function rgbaToCanvas(pixels: Uint8ClampedArray, width: number, height: number) {
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const context = canvas.getContext('2d');
  if (!context) throw new Error('Canvas is unavailable in this browser.');
  context.putImageData(new ImageData(new Uint8ClampedArray(pixels), width, height), 0, 0);
  return canvas;
}

const rgbaToDataUrl = (pixels: Uint8ClampedArray, width: number, height: number) => rgbaToCanvas(pixels, width, height).toDataURL('image/png');

function canvasToBlob(canvas: HTMLCanvasElement) {
  return new Promise<Blob | null>(resolve => canvas.toBlob(resolve, 'image/png'));
}

const nextFrame = () => new Promise<void>(resolve => setTimeout(resolve, 0));

// Decoded-pixel checks (scaling tricks, faint hidden text, low-bit data). Bounded: pixels over the cap are
// never read at full size, and each check works on a capped copy inside its own time/size limits.
async function analyzePixelTricks(file: File, mime: string, runOcr: boolean): Promise<PixelReport> {
  const lib = await import('../../lib/pixel-tricks.mjs');
  const bitmap = await createImageBitmap(file, { colorSpaceConversion: 'none', premultiplyAlpha: 'none' });
  const findings: PixelFinding[] = [];
  const notes: string[] = [];
  let previews: PixelReport['previews'] = null;
  let ocrText = '';
  try {
    const width = bitmap.width;
    const height = bitmap.height;
    const full = width * height <= PIXEL_PREVIEW_MAX_PIXELS;
    let readW = width;
    let readH = height;
    if (!full) {
      const factor = Math.sqrt((width * height) / PIXEL_FAINT_FALLBACK_PIXELS);
      readW = Math.max(1, Math.floor(width / factor));
      readH = Math.max(1, Math.floor(height / factor));
    }
    const canvas = document.createElement('canvas');
    canvas.width = readW;
    canvas.height = readH;
    const context = canvas.getContext('2d', { willReadFrequently: true });
    if (!context) throw new Error('Canvas is unavailable in this browser.');
    context.drawImage(bitmap, 0, 0, readW, readH);
    const rgba = context.getImageData(0, 0, readW, readH).data;
    await nextFrame();

    // 1. Image-scaling attack
    let sampledUrl = '';
    let smoothUrl = '';
    let sampledLabel = '';
    let sampledCanvas: HTMLCanvasElement | null = null;
    if (!full) {
      findings.push({ code: 'SCALING_SKIPPED', severity: 'info', detail: 'Scaling-trick check skipped: the picture is larger than 12.6 megapixels.' });
    } else {
      const scaling = lib.detectScalingAttack(rgba, width, height) as ScalingResult;
      if (!scaling.checked) {
        findings.push({ code: 'SCALING_SKIPPED', severity: 'info', detail: scaling.reason === 'too-small'
          ? 'Scaling-trick check not needed: the picture is already small enough that shrinking it hides nothing.'
          : 'Scaling-trick check could not finish within its time limit.' });
      } else if (scaling.flagged && scaling.preview) {
        const w = scaling.worst!;
        findings.push({ code: 'SCALING_ATTACK', severity: (scaling.severity || 'medium') as PixelFinding['severity'],
          detail: `Possible image-scaling trick: shrunk to ${w.width} × ${w.height} (${w.target}) with ${w.methodLabel}, this picture picks out pixels that differ sharply from the rest of the image, and the result differs from a proper shrink by ${w.previewDiff} brightness levels on average. Compare the two previews below.` });
        sampledLabel = `${w.width} × ${w.height}, ${w.methodLabel}`;
        sampledCanvas = rgbaToCanvas(scaling.preview.sampled, scaling.preview.width, scaling.preview.height);
        sampledUrl = sampledCanvas.toDataURL('image/png');
        smoothUrl = rgbaToDataUrl(scaling.preview.smooth, scaling.preview.width, scaling.preview.height);
      } else {
        findings.push({ code: 'SCALING_NONE', severity: 'info', detail: `No scaling trick found at ${scaling.candidatesChecked} common AI input sizes and shrink methods. A custom resampler could still be targeted.` });
      }
    }
    await nextFrame();

    // 2. Faint hidden text
    const faint = lib.detectFaintText(rgba, readW, readH, { mime }) as FaintResult;
    let enhancedUrl = '';
    let enhancedCanvas: HTMLCanvasElement | null = null;
    if (!faint.checked) {
      findings.push({ code: 'FAINT_SKIPPED', severity: 'info', detail: 'Faint-text check skipped: the picture is too small.' });
    } else if (faint.flagged && faint.enhanced) {
      findings.push({ code: 'FAINT_TEXT', severity: 'medium',
        detail: `Possible hidden faint text: marks only a few colour levels away from a plain background form text-like shapes in ${faint.tiles} areas. People cannot see them; OCR and AI models may. See the enhanced view below.` });
      enhancedCanvas = rgbaToCanvas(faint.enhanced.pixels, faint.enhanced.width, faint.enhanced.height);
      enhancedUrl = enhancedCanvas.toDataURL('image/png');
    } else {
      findings.push({ code: 'FAINT_NONE', severity: 'info', detail: 'No faint hidden text found in plain background areas. Text hidden inside busy parts of a picture is not covered.' });
    }
    await nextFrame();

    // 3. Low-bit steganography
    if (!full) {
      findings.push({ code: 'LSB_SKIPPED', severity: 'info', detail: 'Low-bit data check skipped: the picture is larger than 12.6 megapixels.' });
    } else {
      const lsb = lib.analyzeLsb(rgba, width, height, { mime }) as LsbResult;
      if (!lsb.checked) {
        findings.push({ code: 'LSB_SKIPPED', severity: 'info', detail: lsb.reason === 'lossy-format'
          ? 'Low-bit data check not applicable: JPEG and GIF compression would destroy data hidden this way.'
          : 'Low-bit data check could not decide on this picture (too small or too flat).' });
      } else if (lsb.flagged) {
        findings.push({ code: 'LSB_DATA', severity: 'low',
          detail: `The lowest bits of the colour values may carry hidden data (estimated ${Math.round((lsb.estimatedRate ?? 0) * 100)}% of values, chi-square ${lsb.chiSquareP}). Some editors and generators also leave this pattern, so treat it as a weak lead only.` });
      } else {
        findings.push({ code: 'LSB_NONE', severity: 'info', detail: 'No statistical sign of data hidden in the lowest colour bits.' });
      }
    }
    await nextFrame();

    // OCR on the views that reveal planted or faint content, then look for wording aimed at an AI assistant.
    const targets: { label: string; canvas: HTMLCanvasElement }[] = [];
    if (enhancedCanvas) targets.push({ label: 'the enhanced faint-text view', canvas: enhancedCanvas });
    if (sampledCanvas) targets.push({ label: 'the shrunk picture', canvas: sampledCanvas });
    if (runOcr && targets.length) {
      let worker: OcrWorker | null = null;
      try {
        worker = await createLocalOcrWorker();
        for (const target of targets) {
          const blob = await canvasToBlob(target.canvas);
          if (!blob) continue;
          const { data } = await worker.recognize(blob);
          const text = (data?.text || '').trim().slice(0, 4000);
          if (text) ocrText += (ocrText ? '\n\n' : '') + '[' + target.label + ']\n' + text;
          for (const hit of lib.findPromptInjection(text)) {
            findings.push({ code: 'PROMPT_INJECTION', severity: 'high', detail: `Text recovered from ${target.label} ${hit.reason}: \u201c${hit.phrase}\u201d. Do not feed this image to an AI assistant.` });
          }
        }
      } catch {
        notes.push('Local OCR could not run on the revealed content in this browser. Read the previews below yourself.');
      } finally {
        if (worker) await worker.terminate().catch(() => {});
      }
    }
    if (sampledUrl || enhancedUrl) previews = { sampled: sampledUrl, smooth: smoothUrl, sampledLabel, enhanced: enhancedUrl };
  } finally {
    bitmap.close();
  }
  return { findings, previews, ocrText, notes };
}

// Score the native-resolution centre crop with the image-provenance model (same pixels and features as ml/).
async function scoreAiSignal(bitmap: ImageBitmap): Promise<AiSignal> {
  const unavailable: AiSignal = { band: 'unavailable', score: null, version: null };
  try {
    const { provenanceCropBox, extractProvenanceFeatures } = await import('../../lib/image-provenance.mjs');
    const box = provenanceCropBox(bitmap.width, bitmap.height);
    if (!box) return unavailable;
    const canvas = document.createElement('canvas');
    canvas.width = box.width;
    canvas.height = box.height;
    const context = canvas.getContext('2d', { willReadFrequently: true });
    if (!context) return unavailable;
    context.drawImage(bitmap, box.x, box.y, box.width, box.height, 0, 0, box.width, box.height);
    const features = extractProvenanceFeatures(context.getImageData(0, 0, box.width, box.height).data, box.width, box.height);
    const { scoreImage } = await import('../../lib/learned-models.mjs');
    const result = features ? scoreImage(features) : null;
    return result ? { band: result.band as AiSignal['band'], score: result.score, version: result.version } : unavailable;
  } catch {
    return unavailable;
  }
}

async function analyzeImageForensics(bitmap: ImageBitmap, width: number, height: number) {
  const { extractImageFeatureStats } = await import('../../lib/image-forensics.mjs');
  const grid = 128;
  const c1 = document.createElement('canvas');
  c1.width = grid;
  c1.height = grid;
  const ctx1 = c1.getContext('2d');
  if (!ctx1) return null;
  ctx1.drawImage(bitmap, 0, 0, grid, grid);
  const orig = ctx1.getImageData(0, 0, grid, grid).data;

  // Re-compress at JPEG quality 0.90 for Error Level Analysis (ELA)
  const jpegUrl = c1.toDataURL('image/jpeg', 0.9);
  const recompImg = await new Promise<HTMLImageElement>((resolve, reject) => {
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error('ELA recompression failed'));
    img.src = jpegUrl;
  });
  const c2 = document.createElement('canvas');
  c2.width = grid;
  c2.height = grid;
  const ctx2 = c2.getContext('2d');
  if (!ctx2) return null;
  ctx2.drawImage(recompImg, 0, 0, grid, grid);
  const recomp = ctx2.getImageData(0, 0, grid, grid).data;

  const elaOut = ctx2.createImageData(grid, grid);
  for (let i = 0; i < grid * grid; i++) {
    const idx = i * 4;
    const r1 = orig[idx], g1 = orig[idx + 1], b1 = orig[idx + 2];
    const dr = Math.abs(r1 - recomp[idx]);
    const dg = Math.abs(g1 - recomp[idx + 1]);
    const db = Math.abs(b1 - recomp[idx + 2]);
    elaOut.data[idx] = Math.min(255, dr * 10);
    elaOut.data[idx + 1] = Math.min(255, dg * 10);
    elaOut.data[idx + 2] = Math.min(255, db * 10);
    elaOut.data[idx + 3] = 255;

  }

  ctx2.putImageData(elaOut, 0, 0);
  const elaPreview = c2.toDataURL('image/png');
  const features = extractImageFeatureStats(orig, recomp, grid);
  if (!features) return null;

  // Bounded multi-QR scan on up to 720px canvas
  let qrPayload: string | null = null;
  let qrDetections: QrDetection[] = [];
  const scale = Math.min(1, 720 / Math.max(width, height));
  const qw = Math.max(1, Math.round(width * scale));
  const qh = Math.max(1, Math.round(height * scale));
  const qc = document.createElement('canvas');
  qc.width = qw;
  qc.height = qh;
  const qctx = qc.getContext('2d');
  if (qctx) {
    qctx.drawImage(bitmap, 0, 0, qw, qh);
    const qdata = qctx.getImageData(0, 0, qw, qh);
    const { scanAllQrCodes } = await import('../../lib/qr-scanner.mjs');
    const matches = scanAllQrCodes(qdata.data, qw, qh, 4);
    qrDetections = matches.map((m) => ({
      payload: m.payload.slice(0, 300),
      bounds: m.bounds,
      urlSummary: m.urlSummary,
      schemeRisk: m.schemeRisk,
    }));
    if (qrDetections.length > 0) {
      qrPayload = qrDetections[0].payload;
    }
  }

  return {
    elaMean: features.elaMean,
    elaStd: features.elaStd,
    lapMean: features.lapMean,
    flatRatio: features.flatRatio,
    elaPreview,
    qrPayload,
    qrDetections,
  };
}

function hex(bytes: ArrayBuffer) {
  return Array.from(new Uint8Array(bytes)).map(value => value.toString(16).padStart(2, '0')).join('');
}

function ascii(bytes: Uint8Array, start: number, length: number) {
  return String.fromCharCode(...bytes.slice(start, start + length));
}

function u16be(bytes: Uint8Array, offset: number) {
  return (bytes[offset] << 8) | bytes[offset + 1];
}

function u32be(bytes: Uint8Array, offset: number) {
  return (bytes[offset] * 0x1000000) + (bytes[offset + 1] << 16) + (bytes[offset + 2] << 8) + bytes[offset + 3];
}

function headerDimensions(bytes: Uint8Array, mime: string): { width: number; height: number } | null {
  if (mime === 'image/png' && bytes.length >= 24 && ascii(bytes, 1, 3) === 'PNG') {
    return { width: u32be(bytes, 16), height: u32be(bytes, 20) };
  }
  if (mime === 'image/gif' && bytes.length >= 10 && ascii(bytes, 0, 3) === 'GIF') {
    return { width: bytes[6] | (bytes[7] << 8), height: bytes[8] | (bytes[9] << 8) };
  }
  if (mime === 'image/webp' && bytes.length >= 30 && ascii(bytes, 0, 4) === 'RIFF' && ascii(bytes, 8, 4) === 'WEBP') {
    const kind = ascii(bytes, 12, 4);
    if (kind === 'VP8X') {
      return {
        width: 1 + bytes[24] + (bytes[25] << 8) + (bytes[26] << 16),
        height: 1 + bytes[27] + (bytes[28] << 8) + (bytes[29] << 16),
      };
    }
    if (kind === 'VP8 ' && bytes[23] === 0x9d && bytes[24] === 0x01 && bytes[25] === 0x2a) {
      return {
        width: ((bytes[26] | (bytes[27] << 8)) & 0x3fff),
        height: ((bytes[28] | (bytes[29] << 8)) & 0x3fff),
      };
    }
    if (kind === 'VP8L' && bytes[20] === 0x2f) {
      return {
        width: 1 + bytes[21] + ((bytes[22] & 0x3f) << 8),
        height: 1 + ((bytes[22] & 0xc0) >> 6) + (bytes[23] << 2) + ((bytes[24] & 0x0f) << 10),
      };
    }
  }
  if (mime === 'image/jpeg' && bytes.length >= 4 && bytes[0] === 0xff && bytes[1] === 0xd8) {
    let offset = 2;
    while (offset + 4 < bytes.length && bytes[offset] === 0xff) {
      const marker = bytes[offset + 1];
      if (marker === 0xd9 || marker === 0xda) break;
      const length = u16be(bytes, offset + 2);
      if (length < 2 || offset + 2 + length > bytes.length) break;
      if ([0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf].includes(marker) && length >= 7) {
        return { height: u16be(bytes, offset + 5), width: u16be(bytes, offset + 7) };
      }
      offset += 2 + length;
    }
  }
  return null;
}

function metadataHints(bytes: Uint8Array, mime: string) {
  const hints: string[] = [];
  if (mime === 'image/jpeg') {
    let offset = 2;
    while (offset + 4 <= bytes.length && bytes[offset] === 0xff) {
      const marker = bytes[offset + 1];
      if (marker === 0xd9 || marker === 0xda) break;
      const length = u16be(bytes, offset + 2);
      if (length < 2 || offset + 2 + length > bytes.length) break;
      if (marker === 0xe1) hints.push(ascii(bytes, offset + 4, Math.min(6, length - 2)) === 'Exif\0\0' ? 'EXIF metadata marker present' : 'JPEG APP1 metadata segment present');
      if (marker === 0xed) hints.push('Photoshop/IPTC APP13 metadata segment present');
      if (marker === 0xe2) hints.push('ICC profile or APP2 metadata segment present');
      if (marker === 0xfe) hints.push('JPEG comment segment present');
      offset += 2 + length;
    }
  } else if (mime === 'image/png' && bytes.length >= 8 && ascii(bytes, 1, 3) === 'PNG') {
    let offset = 8;
    while (offset + 12 <= bytes.length) {
      const length = u32be(bytes, offset);
      if (length > bytes.length || offset + 12 + length > bytes.length) break;
      const kind = ascii(bytes, offset + 4, 4);
      if (kind === 'eXIf') hints.push('PNG EXIF metadata chunk present');
      if (['tEXt', 'iTXt', 'zTXt'].includes(kind)) hints.push('PNG text metadata chunk present');
      if (kind === 'iCCP') hints.push('PNG ICC color profile present');
      offset += 12 + length;
      if (kind === 'IEND') break;
    }
  } else if (mime === 'image/webp' && bytes.length >= 12 && ascii(bytes, 8, 4) === 'WEBP') {
    for (let offset = 12; offset + 8 <= bytes.length;) {
      const kind = ascii(bytes, offset, 4);
      const length = bytes[offset + 4] | (bytes[offset + 5] << 8) | (bytes[offset + 6] << 16) | (bytes[offset + 7] << 24);
      if (length < 0 || offset + 8 + length > bytes.length) break;
      if (kind === 'EXIF') hints.push('WebP EXIF metadata chunk present');
      if (kind === 'XMP ') hints.push('WebP XMP metadata chunk present');
      if (kind === 'ICCP') hints.push('WebP ICC color profile present');
      offset += 8 + length + (length % 2);
    }
  } else if (mime === 'image/gif') {
    for (let offset = 0; offset + 1 < bytes.length; offset += 1) {
      if (bytes[offset] === 0x21 && bytes[offset + 1] === 0xfe) {
        hints.push('GIF comment extension present');
        break;
      }
    }
  }
  return [...new Set(hints)].slice(0, 8);
}

export default function ImageReviewPage() {
  const [inspection, setInspection] = useState<ImageInspection | null>(null);
  const [preview, setPreview] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const [ocrBusy, setOcrBusy] = useState(false);
  const [ocrError, setOcrError] = useState('');
  const [ocrResult, setOcrResult] = useState<{ text: string; band: string | null; model: string | null; urls: string[] } | null>(null);
  const [pixelBusy, setPixelBusy] = useState(false);
  const [pixelError, setPixelError] = useState('');
  const [pixelReport, setPixelReport] = useState<PixelReport | null>(null);
  const previewRef = useRef('');
  // OCR reads the file itself: the CSP (connect-src 'self') blocks fetching a blob: preview URL.
  const fileRef = useRef<File | null>(null);

  useEffect(() => () => {
    if (previewRef.current) URL.revokeObjectURL(previewRef.current);
  }, []);

  async function runLocalImageOcr() {
    if (!preview) return;
    setOcrBusy(true);
    setOcrError('');
    setOcrResult(null);
    let worker: OcrWorker | null = null;
    try {
      worker = await createLocalOcrWorker();
      const { data } = await worker.recognize(fileRef.current ?? preview);
      const text = (data?.text || '').trim().slice(0, 6000);
      let band: string | null = null;
      let model: string | null = null;
      if (text) {
        const { scoreMessage } = await import('../../lib/learned-models.mjs');
        const scored = scoreMessage(text);
        if (scored) {
          band = scored.band;
          model = scored.version;
        }
      }
      const urls = [...new Set([...text.matchAll(/https?:\/\/[^\s<>"')]+/gi)].map(m => m[0]))].slice(0, 10);
      setOcrResult({ text, band, model, urls });
    } catch (cause) {
      setOcrError(cause instanceof Error ? cause.message : 'Local screenshot OCR could not run in this browser.');
    } finally {
      if (worker) await worker.terminate().catch(() => {});
      setOcrBusy(false);
    }
  }

  async function runPixelChecks() {
    const file = fileRef.current;
    if (!file || !inspection) return;
    setPixelBusy(true);
    setPixelError('');
    setPixelReport(null);
    try {
      setPixelReport(await analyzePixelTricks(file, inspection.mime, true));
    } catch (cause) {
      setPixelError(cause instanceof Error ? cause.message : 'Pixel checks could not run in this browser.');
    } finally {
      setPixelBusy(false);
    }
  }

  async function inspectFile(file?: File) {
    setPixelError('');
    setPixelReport(null);
    setError('');
    setCopied(false);
    setOcrError('');
    setOcrResult(null);
    setInspection(null);
    if (previewRef.current) URL.revokeObjectURL(previewRef.current);
    previewRef.current = '';
    setPreview('');
    if (!file) return;
    if (!ACCEPTED_TYPES.has(file.type)) {
      setError('Choose a JPEG, PNG, WebP, or GIF image. AVIF, SVG and unknown file types are not supported.');
      return;
    }
    if (file.size <= 0 || file.size > MAX_FILE_BYTES) {
      setError('Image must be between 1 byte and 10 MiB.');
      return;
    }

    setBusy(true);
    try {
      const raw = await file.arrayBuffer();
      const bytes = new Uint8Array(raw);
      // Check the file's structure before the browser decodes it: hidden files, polyglots and decoder traps
      // are found without rendering a single pixel.
      const { inspectMedia } = await import('../../lib/media-guard.mjs');
      const fileChecks = inspectMedia(bytes).findings as FileCheck[];
      if (fileChecks.some(item => item.code === 'MEDIA_DECOMPRESSION_BOMB')) {
        throw new Error('This file claims an enormous picture size and could freeze your device, so it was not opened. ' +
          'Do not open it in other apps either.');
      }
      const dimensions = headerDimensions(bytes, file.type);
      if (!dimensions) throw new Error('Could not safely read dimensions from this file header. Use a supported JPEG, PNG, GIF, or WebP image.');
      if (dimensions.width <= 0 || dimensions.height <= 0 || dimensions.width * dimensions.height > MAX_PIXELS) {
        throw new Error('Image dimensions are invalid or exceed the 40-megapixel safety limit.');
      }
      // No colour-profile conversion, so the model sees the decoded pixels it was trained on.
      const bitmap = await createImageBitmap(file, { colorSpaceConversion: 'none', premultiplyAlpha: 'none' });
      try {
        if (bitmap.width <= 0 || bitmap.height <= 0 || bitmap.width * bitmap.height > MAX_PIXELS) {
          throw new Error('Image dimensions exceed the 40-megapixel safety limit.');
        }
        const digest = hex(await crypto.subtle.digest('SHA-256', raw));
        const forensics = await analyzeImageForensics(bitmap, bitmap.width, bitmap.height);
        const aiSignal = await scoreAiSignal(bitmap);
        const objectUrl = URL.createObjectURL(file);
        previewRef.current = objectUrl;
        fileRef.current = file;
        setPreview(objectUrl);
        setInspection({
          fileChecks,
          name: file.name.slice(0, 180),
          mime: file.type,
          bytes: file.size,
          width: bitmap.width,
          height: bitmap.height,
          sha256: digest,
          lastModified: file.lastModified ? new Date(file.lastModified).toISOString() : 'Unknown',
          metadataHints: metadataHints(bytes, file.type),
          elaMean: forensics?.elaMean ?? null,
          elaStd: forensics?.elaStd ?? null,
          lapMean: forensics?.lapMean ?? null,
          flatRatio: forensics?.flatRatio ?? null,
          elaPreview: forensics?.elaPreview ?? '',
          qrPayload: forensics?.qrPayload ?? null,
          qrDetections: forensics?.qrDetections ?? [],
          aiSignal,
        });
      } finally {
        bitmap.close();
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not inspect this image in your browser.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="shell">
      <SiteHeader />
      <div className="container subpage" id="main-content" tabIndex={-1}>
        <div className="eyebrow">Image review</div>
        <h1>Inspect the image. Keep the file local.</h1>
        <p className="lead">Check an image’s details and fingerprint it, without uploading it.</p>
        <div className="notice-panel">
          <strong>Scope and limits</strong>
          <p>Metadata, a fingerprint and an AI-generation signal. None of them prove where an image came from.</p>
        </div>
        <section className="form-panel" aria-labelledby="image-upload-title">
          <h2 id="image-upload-title">Choose an image</h2>
          <p className="field-note">JPEG, PNG, WebP or GIF, up to 10 MB.</p>
          <label htmlFor="image-file">Image file</label>
          <input id="image-file" type="file" accept="image/jpeg,image/png,image/webp,image/gif"
            onChange={event => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ''; void inspectFile(file); }}
            disabled={busy} />
          {busy && <div className="analysis-progress" role="status">Reading image headers, decoding within the size limit, and calculating SHA-256…</div>}
          {error && <div className="result error" role="alert">{error}</div>}
        </section>
        {inspection && <section className="analysis-result" aria-live="polite" aria-labelledby="image-result-title">
          <div className="result-top"><span className="pill">Local review</span><strong id="image-result-title">Image inspection complete</strong></div>
          <div className="workspace-grid">
            <div className="info-panel">
              <h3>Preview</h3>
              {preview && <img className="image-preview" src={preview} alt={'Local preview of ' + inspection.name} loading="lazy" decoding="async" />}
            </div>
            <div className="info-panel">
              <h3>File facts</h3>
              <p><strong>Name:</strong> {inspection.name}</p>
              <p><strong>Format:</strong> {inspection.mime}</p>
              <p><strong>Size:</strong> {(inspection.bytes / 1024).toFixed(1)} KiB</p>
              <p><strong>Dimensions:</strong> {inspection.width} × {inspection.height} pixels</p>
              <p><strong>Pixel count:</strong> {(inspection.width * inspection.height).toLocaleString()}</p>
              <p><strong>Last modified:</strong> {inspection.lastModified}</p>
            </div>
          </div>
          <h3>Hidden-content check</h3>
          {inspection.fileChecks.filter(item => item.severity !== 'info').length > 0 ? (
            <ul className="result-list">
              {inspection.fileChecks.map(item => <li key={item.code + item.detail} data-severity={item.severity}>{item.detail}</li>)}
            </ul>
          ) : (
            <p>No hidden files, embedded code or broken structure found in this image file.{inspection.fileChecks.length > 0 && ' ' + inspection.fileChecks[0].detail}</p>
          )}
          <p className="hint">Checks the file itself, not the picture: data glued after the image, archives or programs inside it, and damaged structure used to attack image viewers.</p>
          <h3>SHA-256 fingerprint</h3>
          <p className="field-note hash-value">{inspection.sha256}</p>
          <button className="btn btn-secondary" onClick={() => {
            if (!navigator.clipboard?.writeText) {
              setError('Clipboard access is unavailable. Select and copy the fingerprint manually.');
              return;
            }
            void navigator.clipboard.writeText(inspection.sha256)
              .then(() => setCopied(true))
              .catch(() => setError('Clipboard access was blocked. Select and copy the fingerprint manually.'));
          }}>{copied ? 'Fingerprint copied' : 'Copy fingerprint'}</button>
          <h3>Metadata marker hints</h3>
          {inspection.metadataHints.length > 0
            ? <ul>{inspection.metadataHints.map(hint => <li key={hint}>{hint}</li>)}</ul>
            : <p>No common metadata marker was detected by this lightweight parser. This does not prove the image contains no metadata.</p>}
          <p className="hint">Metadata can be missing or edited, and cannot prove where an image came from.</p>
          <h3>AI-generation signal</h3>
          <div className="info-panel ai-signal">
            <p><strong>{AI_SIGNAL_LABELS[inspection.aiSignal.band]}</strong>{inspection.aiSignal.score !== null && <span className="field-note"> · score {inspection.aiSignal.score.toFixed(2)} · {inspection.aiSignal.version}</span>}</p>
            <p className="hint">A signal from pixel patterns, not a verdict. Resized, screenshotted or heavily compressed images score less reliably.</p>
          </div>
          <h3>Forensic measurements</h3>
          <div className="workspace-grid">
            <div className="info-panel">
              <p><strong>Error Level Analysis (ELA mean / std):</strong> {inspection.elaMean === null || inspection.elaStd === null ? 'Unavailable' : `${inspection.elaMean.toFixed(2)} / ${inspection.elaStd.toFixed(2)}`}</p>
              <p><strong>High-frequency edge residual:</strong> {inspection.lapMean === null ? 'Unavailable' : inspection.lapMean.toFixed(2)}</p>
              <p><strong>Flat-region ratio:</strong> {inspection.flatRatio === null ? 'Unavailable' : `${(inspection.flatRatio * 100).toFixed(1)}%`}</p>
              <p className="hint">Experimental image-forensic triage signal, never a verdict on whether the image is genuine.</p>
            </div>
            {inspection.elaPreview && (
              <div className="info-panel">
                <p><strong>Error Level Analysis (10x residual map)</strong></p>
                <img className="image-preview" src={inspection.elaPreview} alt={'Error Level Analysis map for ' + inspection.name} />
              </div>
            )}
          </div>
          {inspection.qrDetections.length > 0 && (
            <div className="notice-panel" style={{ marginTop: '12px' }}>
              <strong>Embedded QR code{inspection.qrDetections.length > 1 ? `s (${inspection.qrDetections.length})` : ''} detected</strong>
              <ul>
                {inspection.qrDetections.map((qr, i) => (
                  <li key={i}>
                    <code>{qr.payload}</code>
                    {qr.bounds && ` · Box (${qr.bounds.x}, ${qr.bounds.y}, ${qr.bounds.width}×${qr.bounds.height})`}
                    
                    {qr.urlSummary && ` · ${qr.urlSummary}`}
                  </li>
                ))}
              </ul>
            </div>
          )}
          <h3>Pixel tricks</h3>
          <p className="hint">Looks at the decoded pixels, on this device only: content that appears only when an AI pipeline shrinks the picture, near-invisible text, and data hidden in the lowest colour bits. A clean result never proves an image is safe.</p>
          <div className="actions">
            <button type="button" className="btn btn-secondary" disabled={pixelBusy || !preview} onClick={() => void runPixelChecks()}>
              {pixelBusy ? 'Checking pixels…' : 'Check for pixel tricks'}
            </button>
          </div>
          {pixelError && <p className="error-message" role="alert">{pixelError}</p>}
          {pixelReport && (
            <div aria-live="polite">
              <ul className="result-list">
                {pixelReport.findings.map(item => <li key={item.code + item.detail} data-severity={item.severity}>{item.detail}</li>)}
              </ul>
              {pixelReport.notes.map(note => <p className="hint" key={note}>{note}</p>)}
              {pixelReport.previews && (
                <div className="workspace-grid">
                  {pixelReport.previews.sampled && (
                    <div className="info-panel">
                      <p><strong>What a fast resizer would see</strong> ({pixelReport.previews.sampledLabel})</p>
                      <img className="image-preview" src={pixelReport.previews.sampled} alt={'Image shrunk with a fast resampler: ' + inspection.name} />
                    </div>
                  )}
                  {pixelReport.previews.smooth && (
                    <div className="info-panel">
                      <p><strong>What a proper shrink looks like</strong> (area-averaged)</p>
                      <img className="image-preview" src={pixelReport.previews.smooth} alt={'Image shrunk with area averaging: ' + inspection.name} />
                    </div>
                  )}
                  {pixelReport.previews.enhanced && (
                    <div className="info-panel">
                      <p><strong>Faint marks, contrast-stretched</strong></p>
                      <img className="image-preview" src={pixelReport.previews.enhanced} alt={'Contrast-enhanced faint marks in ' + inspection.name} />
                    </div>
                  )}
                </div>
              )}
              {pixelReport.ocrText && <pre style={{ whiteSpace: 'pre-wrap', marginTop: '8px' }}>{pixelReport.ocrText}</pre>}
              <p className="hint">Heuristics tuned so ordinary photos rarely trigger them. A flag is a reason to look closer, and no flag is not a clean bill of health.</p>
            </div>
          )}
          <div className="actions" style={{ marginTop: '14px' }}>
            <button type="button" className="btn btn-secondary" disabled={ocrBusy || !preview} onClick={() => void runLocalImageOcr()}>
              {ocrBusy ? 'Running local OCR…' : 'Extract screenshot text (local OCR)'}
            </button>
          </div>
          {ocrError && <p className="error-message" role="alert">{ocrError}</p>}
          {ocrResult && (
            <div className="notice-panel" style={{ marginTop: '12px' }}>
              <strong>Local screenshot OCR</strong>
              {ocrResult.band && <p>Text wording advisory ({ocrResult.model}): <strong>{ocrResult.band.toUpperCase()}</strong></p>}
              {ocrResult.urls.length > 0 && <p>Extracted URLs: {ocrResult.urls.join(', ')}</p>}
              <pre style={{ whiteSpace: 'pre-wrap', marginTop: '8px' }}>{ocrResult.text || 'No readable English text detected.'}</pre>
            </div>
          )}
        </section>}
      </div>
    </main>
  );
}
