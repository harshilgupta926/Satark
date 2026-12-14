'use client';

import SiteHeader from '../site-header';
import { type SyntheticEvent, useEffect, useRef, useState } from 'react';
import { Activity, Download, Fingerprint, RotateCcw, ScanSearch, Video } from '../../components/icons';

const MAX_VIDEO_BYTES = 50 * 1024 * 1024;
const MAX_VIDEO_SECONDS = 120;
const MAX_VIDEO_PIXELS = 3840 * 2160;
const MAX_SAMPLE_COUNT = 6;
const SAMPLE_POINTS = [0.08, 0.22, 0.38, 0.54, 0.72, 0.90];

type MediaMetadata = {
  durationSeconds: number;
  width: number;
  height: number;
  bytes: number;
  type: string;
  lastModified: string;
  withinLimits: boolean;
};
type SampledFrame = {
  index: number;
  timestampSeconds: number;
  width: number;
  height: number;
  sha256: string;
  meanLuminance: number;
  aiBand: string;
  aiScore: number | null;
  preview: string;
};
type FrameSummary = { scored: number; max: number | null; median: number | null; maxBand: string; medianBand: string };
type MediaReview = {
  fileName: string;
  fileSha256: string;
  metadata: MediaMetadata;
  sampledAt: string;
  frames: SampledFrame[];
  aiSummary: FrameSummary;
  aiModel: string | null;
};

const formatSignal = (band: string, score: number | null) =>
  band.toUpperCase() + (score === null ? '' : ' · ' + score.toFixed(2));

function sha256(bytes: ArrayBuffer) {
  return crypto.subtle.digest('SHA-256', bytes).then(digest =>
    Array.from(new Uint8Array(digest)).map(value => value.toString(16).padStart(2, '0')).join(''),
  );
}

function formatDuration(seconds: number) {
  if (!Number.isFinite(seconds) || seconds < 0) return 'Unknown';
  const minutes = Math.floor(seconds / 60);
  const remainder = (seconds % 60).toFixed(2).padStart(5, '0');
  return minutes + ':' + remainder;
}

function waitForSeek(video: HTMLVideoElement, target: number) {
  return new Promise<void>((resolve, reject) => {
    let settled = false;
    const cleanup = () => {
      video.removeEventListener('seeked', onSeeked);
      video.removeEventListener('error', onError);
      window.clearTimeout(timer);
    };
    const finish = (cause?: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      cause ? reject(cause) : resolve();
    };
    const onSeeked = () => finish();
    const onError = () => finish(new Error('The browser could not decode one of the requested sample frames.'));
    const timer = window.setTimeout(() => finish(new Error('The browser timed out while seeking to a sample frame.')), 8_000);
    video.addEventListener('seeked', onSeeked, { once: true });
    video.addEventListener('error', onError, { once: true });
    if (video.readyState >= 2 && Math.abs(video.currentTime - target) < 0.025) {
      queueMicrotask(() => finish());
    } else {
      try {
        video.currentTime = target;
      } catch {
        finish(new Error('The video could not seek to the requested sample time.'));
      }
    }
  });
}

async function captureFrame(video: HTMLVideoElement, timestamp: number, index: number): Promise<SampledFrame> {
  const maxWidth = 640;
  const maxHeight = 360;
  const scale = Math.min(1, maxWidth / video.videoWidth, maxHeight / video.videoHeight);
  const width = Math.max(1, Math.round(video.videoWidth * scale));
  const height = Math.max(1, Math.round(video.videoHeight * scale));
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const context = canvas.getContext('2d', { willReadFrequently: true });
  if (!context) throw new Error('This browser could not prepare a local frame for review.');
  context.drawImage(video, 0, 0, width, height);

  const pixels = context.getImageData(0, 0, width, height).data;
  let luminanceTotal = 0;
  let samples = 0;
  const stride = 4 * 16;
  for (let offset = 0; offset < pixels.length; offset += stride) {
    luminanceTotal += 0.2126 * pixels[offset] + 0.7152 * pixels[offset + 1] + 0.0722 * pixels[offset + 2];
    samples++;
  }

  const encodedFrame = await new Promise<Blob>((resolve, reject) => {
    canvas.toBlob(blob => blob ? resolve(blob) : reject(new Error('The browser could not encode a frame preview.')), 'image/jpeg', 0.8);
  });

  // AI-generation signal: score a native-resolution centre crop of the frame with the image model.
  let aiBand = 'unavailable';
  let aiScore: number | null = null;
  try {
    const { provenanceCropBox, extractProvenanceFeatures } = await import('../../lib/image-provenance.mjs');
    const box = provenanceCropBox(video.videoWidth, video.videoHeight);
    const frameCanvas = document.createElement('canvas');
    const frameContext = box ? (() => {
      frameCanvas.width = box.width;
      frameCanvas.height = box.height;
      return frameCanvas.getContext('2d', { willReadFrequently: true });
    })() : null;
    if (box && frameContext) {
      frameContext.drawImage(video, box.x, box.y, box.width, box.height, 0, 0, box.width, box.height);
      const features = extractProvenanceFeatures(frameContext.getImageData(0, 0, box.width, box.height).data, box.width, box.height);
      const { imageFrameAdvisory } = await import('../../lib/image-frame-advisory.mjs');
      const signal = await imageFrameAdvisory(features);
      aiBand = signal.band;
      aiScore = signal.score;
    }
    frameCanvas.width = 0;
    frameCanvas.height = 0;
  } catch {
    aiBand = 'unavailable';
    aiScore = null;
  }

  const preview = await new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new Error('The browser could not prepare a local frame preview.'));
    reader.onload = () => typeof reader.result === 'string'
      ? resolve(reader.result)
      : reject(new Error('The browser returned an invalid frame preview.'));
    reader.readAsDataURL(encodedFrame);
  });
  canvas.width = 0;
  canvas.height = 0;
  const digest = await sha256(await encodedFrame.arrayBuffer());
  return {
    index,
    timestampSeconds: timestamp,
    width,
    height,
    sha256: digest,
    meanLuminance: samples ? Math.round((luminanceTotal / samples) * 10) / 10 : 0,
    aiBand,
    aiScore,
    preview,
  };
}

function exportSummary(review: MediaReview) {
  const text = [
    'SATARK SENTINEL — LOCAL VIDEO FRAME REVIEW',
    'Triage and sampling metadata only. This is not a deepfake, authenticity or chain-of-custody verdict.',
    '',
    'File: ' + review.fileName,
    'MIME type: ' + (review.metadata.type || 'Not provided by browser'),
    'Bytes: ' + review.metadata.bytes,
    'SHA-256: ' + review.fileSha256,
    'Duration seconds: ' + review.metadata.durationSeconds,
    'Dimensions: ' + review.metadata.width + ' × ' + review.metadata.height,
    'Sampled frame count: ' + review.frames.length,
    'Inspected at: ' + review.sampledAt,
    '',
    'Frame samples',
    ...review.frames.map(frame => [
      'Frame ' + frame.index + ' at ' + frame.timestampSeconds.toFixed(3) + ' s',
      '  Preview dimensions: ' + frame.width + ' × ' + frame.height,
      '  Sampled preview SHA-256: ' + frame.sha256,
      '  Mean preview luminance (0–255): ' + frame.meanLuminance,
      '  AI-generation signal: ' + formatSignal(frame.aiBand, frame.aiScore),
    ].join('\n')),
    '',
    'AI-generation signal across frames (' + (review.aiModel ?? 'model unavailable') + '; a signal, not a verdict)',
    '  Highest frame: ' + formatSignal(review.aiSummary.maxBand, review.aiSummary.max),
    '  Median frame: ' + formatSignal(review.aiSummary.medianBand, review.aiSummary.median),
    '  Frames scored: ' + review.aiSummary.scored + ' of ' + review.frames.length,
    '',
    'Limitations',
    '- Only six representative times are sampled. Motion between samples is not inspected.',
    '- The browser decoder determines the frames and media metadata available to this tool.',
    '- Audio is not transcribed or analyzed; container/codec forensic metadata is not extracted.',
    '- Preview hashes identify encoded JPEG previews, not the corresponding original source frame bytes.',
    '- A low-light or unusually bright frame measurement is not evidence of tampering.',
    '- The AI-generation signal comes from an image model; video compression makes frame scores less reliable.',
    '- No file upload, third-party analysis API, or automatic media destination request is performed by this page.',
  ].join('\n');

  const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = 'satark-media-review-summary.txt';
  anchor.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export default function MediaReviewPage() {
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [objectUrl, setObjectUrl] = useState('');
  const [metadata, setMetadata] = useState<MediaMetadata | null>(null);
  const [review, setReview] = useState<MediaReview | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  useEffect(() => {
    if (!file) {
      setObjectUrl('');
      return;
    }
    const url = URL.createObjectURL(file);
    setObjectUrl(url);
    return () => URL.revokeObjectURL(url);
  }, [file]);

  function clear() {
    setFile(null);
    setMetadata(null);
    setReview(null);
    setError('');
    setNotice('');
  }

  function chooseFile(next: File | null) {
    setError('');
    setNotice('');
    setReview(null);
    setMetadata(null);
    if (!next) {
      setFile(null);
      return;
    }
    const lowerName = next.name.toLocaleLowerCase();
    const isSupported = next.type === 'video/mp4' || next.type === 'video/webm' ||
      lowerName.endsWith('.mp4') || lowerName.endsWith('.webm');
    if (!isSupported) {
      setFile(null);
      setError('Use an MP4 or WebM video. MOV, AVI, MKV and audio-only files are not supported in this browser workflow.');
      return;
    }
    if (next.size === 0) {
      setFile(null);
      setError('This file is empty.');
      return;
    }
    if (next.size > MAX_VIDEO_BYTES) {
      setFile(null);
      setError('Video files are limited to 50 MiB. Trim the clip or select a smaller segment.');
      return;
    }
    void checkThenLoad(next);
  }

  // Check the file's structure before the browser plays it: a "video" that is really something else, or that
  // carries a hidden archive, program or script, is never handed to the video decoder.
  async function checkThenLoad(next: File) {
    setFile(null);
    try {
      const { inspectMedia } = await import('../../lib/media-guard.mjs');
      const checked = inspectMedia(new Uint8Array(await next.arrayBuffer()));
      if (checked.container !== 'mp4' && checked.container !== 'matroska') {
        setError('This file is not really an MP4 or WebM video, whatever its name says, so it was not opened. Treat it with suspicion.');
        return;
      }
      const serious = checked.findings.find(item => item.severity === 'high');
      if (serious) {
        setError('This video was not opened. ' + serious.detail);
        return;
      }
      const caution = checked.findings.find(item => item.severity === 'medium' || item.severity === 'low');
      if (caution) setNotice(caution.detail);
      setFile(next);
    } catch {
      setError('The file could not be read. Try selecting it again.');
    }
  }

  function handleMetadata(event: SyntheticEvent<HTMLVideoElement>) {
    const video = event.currentTarget;
    const selected = file;
    if (!selected || !objectUrl || video.currentSrc !== objectUrl) return;
    const durationSeconds = video.duration;
    const width = video.videoWidth;
    const height = video.videoHeight;
    const withinLimits = Number.isFinite(durationSeconds) && durationSeconds > 0 &&
      durationSeconds <= MAX_VIDEO_SECONDS && width > 0 && height > 0 && width * height <= MAX_VIDEO_PIXELS;
    setMetadata({
      durationSeconds,
      width,
      height,
      bytes: selected.size,
      type: selected.type,
      lastModified: new Date(selected.lastModified).toISOString(),
      withinLimits,
    });
    setReview(null);
    if (!Number.isFinite(durationSeconds) || durationSeconds <= 0) {
      setError('The browser could not read a finite video duration. Try exporting a supported MP4 or WebM file.');
    } else if (durationSeconds > MAX_VIDEO_SECONDS) {
      setError('This clip is longer than 120 seconds. Trim it and inspect a shorter segment.');
    } else if (!width || !height || width * height > MAX_VIDEO_PIXELS) {
      setError('Frame dimensions are invalid or exceed the 4K pixel-processing limit.');
    } else {
      // A container may emit a late error after usable metadata has arrived.
      // Keep the metadata state honest; frame decoding failures are surfaced by inspect().
      setError('');
      setNotice('Video metadata loaded locally. No upload has occurred.');
    }
  }

  async function inspect() {
    setError('');
    setNotice('');
    setReview(null);
    const video = videoRef.current;
    if (!file || !metadata || !video) {
      setError('Choose a supported video and wait for its metadata to load.');
      return;
    }
    if (!metadata.withinLimits) {
      setError('This video exceeds the local processing limits.');
      return;
    }

    setBusy(true);
    try {
      if (video.readyState < 2) {
        await new Promise<void>((resolve, reject) => {
          const timer = window.setTimeout(() => reject(new Error('The video preview did not become ready in time.')), 8_000);
          video.addEventListener('loadeddata', () => { window.clearTimeout(timer); resolve(); }, { once: true });
          video.addEventListener('error', () => { window.clearTimeout(timer); reject(new Error('The browser could not decode this video.')); }, { once: true });
        });
      }
      video.pause();
      const originalHash = await sha256(await file.arrayBuffer());
      const duration = metadata.durationSeconds;
      const times = SAMPLE_POINTS.slice(0, MAX_SAMPLE_COUNT)
        .map(fraction => Math.min(Math.max(0.05, duration * fraction), Math.max(0.05, duration - 0.05)))
        .filter((value, index, items) => items.findIndex(candidate => Math.abs(candidate - value) < 0.025) === index);
      if (!times.length) throw new Error('The clip is too short to sample reliable representative frames.');

      const frames: SampledFrame[] = [];
      for (let index = 0; index < times.length; index++) {
        const target = times[index];
        await waitForSeek(video, target);
        frames.push(await captureFrame(video, target, index + 1));
      }

      const [{ combineFrameScores }, { MODELS }] = await Promise.all([
        import('../../lib/image-frame-advisory.mjs'),
        import('../../lib/learned-models.mjs'),
      ]);
      setReview({
        fileName: file.name,
        fileSha256: originalHash,
        metadata,
        sampledAt: new Date().toISOString(),
        frames,
        aiSummary: combineFrameScores(frames.map(frame => ({ score: frame.aiScore })), MODELS.image.thresholds),
        aiModel: MODELS.image.name,
      });
      setNotice('Local frame sampling complete. The file was not uploaded or sent to an external analysis service.');
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'The video could not be inspected in this browser.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="shell">
      <SiteHeader />
      <div className="container subpage local-review-page" id="main-content" tabIndex={-1}>
        <div className="eyebrow">Media</div>
        <h1>Inspect the <span>frames.</span></h1>
        <p className="lead">Check a video’s details and pull a few frames to look at, without uploading it.</p>

        <section className="form-panel" aria-labelledby="media-input-heading">
          <div className="panel-kicker">Supported input</div>
          <h2 id="media-input-heading">Choose a video</h2>
          <p className="muted">MP4 or WebM, up to 50 MB and 2 minutes. Audio is not analysed.</p>
          <label className="field-label" htmlFor="media-file">Video file</label>
          <input id="media-file" type="file" accept="video/mp4,video/webm,.mp4,.webm" disabled={busy} onChange={event => chooseFile(event.target.files?.[0] ?? null)} />
          {file && <div className="file-selection"><Video size={18} /><div><strong>{file.name}</strong><span>{(file.size / (1024 * 1024)).toFixed(2)} MiB · local preview</span></div><button type="button" className="btn btn-secondary" onClick={clear} disabled={busy}><RotateCcw size={14} /> Clear</button></div>}
          {objectUrl && <div className="local-video-preview"><video ref={videoRef} src={objectUrl} controls playsInline preload="metadata" onLoadedMetadata={handleMetadata} onError={event => {
            const video = event.currentTarget;
            if (video.currentSrc !== objectUrl) return;
            const hasUsableMetadata = Number.isFinite(video.duration) && video.duration > 0 && video.videoWidth > 0 && video.videoHeight > 0;
            if (!hasUsableMetadata) setError('This browser cannot decode the selected video. Try a supported MP4 or WebM re-encoded with a browser-compatible codec.');
          }} aria-label="Locally loaded video preview" /></div>}
          {metadata && (
            <div className="local-review-stats">
              <article className="local-review-stat"><span>Duration</span><strong>{formatDuration(metadata.durationSeconds)}</strong></article>
              <article className="local-review-stat"><span>Frame size</span><strong>{metadata.width} × {metadata.height}</strong></article>
              <article className="local-review-stat"><span>File size</span><strong>{(metadata.bytes / (1024 * 1024)).toFixed(2)} MiB</strong></article>
            </div>
          )}
          {error && <p className="error-message" role="alert">{error}</p>}
          {notice && <p className="success-message" role="status">{notice}</p>}
          <div className="actions">
            <button type="button" className="btn btn-primary" onClick={() => void inspect()} disabled={!file || !metadata?.withinLimits || busy}>
              <ScanSearch size={16} /> {busy ? 'Sampling frames locally…' : 'Inspect six representative frames'}
            </button>
          </div>
        </section>

        {review && (
          <section className="form-panel" aria-labelledby="media-results-heading">
            <div className="panel-heading">
              <div><div className="panel-kicker">Inspection results</div><h2 id="media-results-heading">Sampled frame timeline</h2></div>
              <span className="safe-chip"><Activity size={14} /> {review.frames.length} LOCAL SAMPLES</span>
            </div>
            <div className="local-review-hash"><span><Fingerprint size={15} /> Original file SHA-256</span><code>{review.fileSha256}</code></div>
            <div className="local-review-stats">
              <article className="local-review-stat"><span>AI signal · highest frame</span><strong>{formatSignal(review.aiSummary.maxBand, review.aiSummary.max)}</strong></article>
              <article className="local-review-stat"><span>AI signal · median frame</span><strong>{formatSignal(review.aiSummary.medianBand, review.aiSummary.median)}</strong></article>
              <article className="local-review-stat"><span>Frames scored</span><strong>{review.aiSummary.scored} of {review.frames.length}</strong></article>
            </div>
            <p className="hint">A signal from pixel patterns, not a verdict. Video compression makes frame scores less reliable.</p>
            <p className="hint">Each frame has its own fingerprint; it is not a fingerprint of the original video.</p>
            <div className="media-frame-grid">
              {review.frames.map(frame => <article className="media-frame-card" key={frame.index}>
                <img src={frame.preview} alt={'Locally sampled video frame ' + frame.index + ' at ' + frame.timestampSeconds.toFixed(2) + ' seconds'} loading="lazy" decoding="async" />
                <div className="media-frame-meta"><span>FRAME {String(frame.index).padStart(2, '0')}</span><strong>{frame.timestampSeconds.toFixed(2)} s</strong></div>
                <div className="media-luminance"><span>Mean preview luminance</span><strong>{frame.meanLuminance} / 255</strong></div>
                <div className="media-luminance"><span>AI signal</span><strong>{formatSignal(frame.aiBand, frame.aiScore)}</strong></div>
                <code>SHA-256 {frame.sha256}</code>
              </article>)}
            </div>
            <div className="actions"><button type="button" className="btn btn-primary" onClick={() => exportSummary(review)}><Download size={15} /> Export summary (TXT)</button><button type="button" className="btn btn-secondary" onClick={() => setReview(null)}><RotateCcw size={15} /> Clear sample report</button></div>
          </section>
        )}
      </div>
    </main>
  );
}
