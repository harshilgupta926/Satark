/**
 * SATARK Pixel Tricks: checks for attacks hidden in an image's pixels (not its file structure; see media-guard.mjs).
 * Everything runs on decoded RGBA pixels, in the browser, within fixed time and memory limits.
 *  1. Image-scaling attacks: a picture that looks harmless at full size but turns into different content
 *     (for example instructions aimed at an AI assistant) once an AI pipeline shrinks it with fast
 *     nearest-neighbour or bilinear (no anti-alias) resampling.
 *  2. Faint hidden text: writing only 1 to 12 colour levels away from its background, invisible to people
 *     but readable by OCR and AI models.
 *  3. LSB steganography: data hidden in the lowest bit of each colour value (sample-pair analysis and the
 *     Westfeld-Pfitzmann chi-square test). Natural images can trigger this, so it is only ever a weak lead.
 * Nothing here proves an image is safe; a clean result only means these checks found nothing.
 */

export const PIXEL_LIMITS = Object.freeze({
  scalingMaxPixels: 12_600_000, // a 12 MP phone photo fits; larger images skip the scaling check
  scalingSamplesPerCandidate: 40_000,
  faintWorkPixels: 3_000_000,
  lsbMaxPixels: 4_000_000,
});

// Calibrated on 800 real photos (400 commoncatalog-cc-by + 400 pd12m, ml/.datasets/image-v2; 573 big enough for the scaling
// check). False alarms: scaling 0/573 (worst real photo: isolated share 0.12, ratio 1.61 against limits 0.12 and 2.2);
// faint text 0/800 in lossy mode, 1/800 if a photo is treated as lossless; LSB 0/800 even with every photo forced into
// the lossless path (real chi-square p topped out at 0.27 against the 0.95 limit; the rate estimate alone fires on ~9%
// of real photos, so the chi-square gate is what keeps them quiet. It also means partly filled payloads are not flagged).
// Known misses: faint text under 10 levels in JPEG/WebP; hidden text in busy picture areas; custom resamplers.
export const PIXEL_THRESHOLDS = Object.freeze({
  scalingIsolatedShare: 0.12, // share of sampled pixels that differ sharply from both of their shifted neighbours
  scalingRatio: 2.2, // sampled-vs-shifted difference over shifted-vs-shifted difference
  scalingMinDiff: 14, // grey levels
  faintMinTiles: 4, // touching tiles (24 px each) in the largest group
  faintDominance: 0.5, // share of a tile's faint pixels that are exactly one colour (writing is drawn in one colour)
  faintMinTilesLossy: 10, // same, for lossy files (compression noise makes small groups unreliable)
  faintLossyTolerance: 2, // JPEG/WebP/GIF: levels of compression noise treated as background
  faintLossyMeanLevel: 6, // JPEG/WebP/GIF: average level of the marks
  faintMinLevel: 2, // colour levels the dominant mark colour must differ from the background
  lsbRate: 0.3, // sample-pair estimate of the share of colour values carrying hidden bits
  lsbChiP: 0.95,
});

const SCALE_TARGETS = [224, 256, 299, 336, 384, 448, 512, 640, 768, 1024];
const SCALE_METHODS = ['nearest', 'nearest-center', 'bilinear', 'bilinear-corners'];
const METHOD_LABELS = {
  nearest: 'nearest-neighbour (OpenCV / TensorFlow style)',
  'nearest-center': 'nearest-neighbour (Pillow / PyTorch style)',
  bilinear: 'bilinear without anti-aliasing',
  'bilinear-corners': 'bilinear without anti-aliasing (corner-aligned)',
};

function validRgba(rgba, width, height) {
  return Boolean(rgba && typeof rgba.length === 'number' && Number.isInteger(width) && Number.isInteger(height)
    && width > 0 && height > 0 && rgba.length >= width * height * 4);
}

const luma = (px, i) => (px[i] * 77 + px[i + 1] * 150 + px[i + 2] * 29) >> 8;

/* ------------------------------------------------------------------ 1. scaling attacks */

function candidateShapes(width, height) {
  const long = Math.max(width, height);
  const short = Math.min(width, height);
  const seen = new Set();
  const shapes = [];
  const add = (w, h, label) => {
    w = Math.max(1, Math.round(w));
    h = Math.max(1, Math.round(h));
    const key = w + 'x' + h;
    if (seen.has(key)) return;
    if (width / w < 3 || height / h < 3) return; // too little shrinking for the trick to hide anything
    seen.add(key);
    shapes.push({ w, h, label });
  };
  for (const t of SCALE_TARGETS) {
    add(width * t / long, height * t / long, `${t} px long side`);
    if (width !== height) {
      add(t, t, `${t} × ${t} square`);
      add(width * t / short, height * t / short, `${t} px short side`);
    }
  }
  return shapes;
}

// Source coordinate for output index i (before any probe offset).
function sourcePos(method, i, scale, outSize, inSize) {
  if (method === 'nearest') return Math.floor(i * scale);
  if (method === 'nearest-center') return Math.floor((i + 0.5) * scale);
  if (method === 'bilinear') return Math.max(0, (i + 0.5) * scale - 0.5);
  return outSize > 1 ? i * (inSize - 1) / (outSize - 1) : 0; // bilinear-corners
}

function sampleLuma(px, width, height, method, sx, sy) {
  if (method === 'nearest' || method === 'nearest-center') {
    const x = Math.min(width - 1, Math.max(0, sx | 0));
    const y = Math.min(height - 1, Math.max(0, sy | 0));
    return luma(px, (y * width + x) * 4);
  }
  const x0 = Math.min(width - 1, Math.max(0, Math.floor(sx)));
  const y0 = Math.min(height - 1, Math.max(0, Math.floor(sy)));
  const x1 = Math.min(width - 1, x0 + 1);
  const y1 = Math.min(height - 1, y0 + 1);
  const fx = Math.min(1, Math.max(0, sx - x0));
  const fy = Math.min(1, Math.max(0, sy - y0));
  const a = luma(px, (y0 * width + x0) * 4);
  const b = luma(px, (y0 * width + x1) * 4);
  const c = luma(px, (y1 * width + x0) * 4);
  const d = luma(px, (y1 * width + x1) * 4);
  return (a * (1 - fx) + b * fx) * (1 - fy) + (c * (1 - fx) + d * fx) * fy;
}

function scoreCandidate(px, width, height, shape, method) {
  const sx = width / shape.w;
  const sy = height / shape.h;
  const step = Math.max(1, Math.floor(Math.min(sx, sy) / 3));
  const stride = Math.max(1, Math.ceil(Math.sqrt((shape.w * shape.h) / PIXEL_LIMITS.scalingSamplesPerCandidate)));
  let n = 0;
  let sumOnGrid = 0;
  let sumOffGrid = 0;
  let isolated = 0;
  for (let oy = 0; oy < shape.h; oy += stride) {
    const py = sourcePos(method, oy, sy, shape.h, height);
    for (let ox = 0; ox < shape.w; ox += stride) {
      const pxPos = sourcePos(method, ox, sx, shape.w, width);
      const on = sampleLuma(px, width, height, method, pxPos, py);
      const off1 = sampleLuma(px, width, height, method, pxPos + step, py + step);
      const off2 = sampleLuma(px, width, height, method, pxPos + 2 * step, py + 2 * step);
      const dOn = Math.abs(on - off1);
      const dOff = Math.abs(off1 - off2);
      sumOnGrid += dOn;
      sumOffGrid += dOff;
      if (dOn > 24 && Math.abs(on - off2) > 24 && dOff < 12) isolated += 1;
      n += 1;
    }
  }
  const onGrid = sumOnGrid / n;
  const offGrid = sumOffGrid / n;
  return { onGrid, offGrid, ratio: onGrid / (offGrid + 2), isolatedShare: isolated / n, samples: n };
}

/** RGBA downscale exactly as the named method would do it (what an AI pipeline would see). */
export function sampledDownscale(rgba, width, height, w, h, method) {
  const out = new Uint8ClampedArray(w * h * 4);
  const sx = width / w;
  const sy = height / h;
  for (let oy = 0; oy < h; oy += 1) {
    const py = sourcePos(method, oy, sy, h, height);
    for (let ox = 0; ox < w; ox += 1) {
      const pxPos = sourcePos(method, ox, sx, w, width);
      const o = (oy * w + ox) * 4;
      if (method === 'nearest' || method === 'nearest-center') {
        const i = (Math.min(height - 1, py | 0) * width + Math.min(width - 1, pxPos | 0)) * 4;
        out[o] = rgba[i]; out[o + 1] = rgba[i + 1]; out[o + 2] = rgba[i + 2];
      } else {
        const x0 = Math.min(width - 1, Math.floor(pxPos));
        const y0 = Math.min(height - 1, Math.floor(py));
        const x1 = Math.min(width - 1, x0 + 1);
        const y1 = Math.min(height - 1, y0 + 1);
        const fx = Math.min(1, pxPos - x0);
        const fy = Math.min(1, py - y0);
        for (let c = 0; c < 3; c += 1) {
          const a = rgba[(y0 * width + x0) * 4 + c];
          const b = rgba[(y0 * width + x1) * 4 + c];
          const d0 = rgba[(y1 * width + x0) * 4 + c];
          const d1 = rgba[(y1 * width + x1) * 4 + c];
          out[o + c] = (a * (1 - fx) + b * fx) * (1 - fy) + (d0 * (1 - fx) + d1 * fx) * fy;
        }
      }
      out[o + 3] = 255;
    }
  }
  return out;
}

/** Area-averaged RGBA downscale (what a person sees when the picture is shrunk properly). */
export function areaDownscale(rgba, width, height, w, h) {
  const sums = new Float64Array(w * h * 3);
  const counts = new Uint32Array(w * h);
  const colOf = new Uint32Array(width);
  for (let x = 0; x < width; x += 1) colOf[x] = Math.min(w - 1, Math.floor(x * w / width));
  for (let y = 0; y < height; y += 1) {
    const row = Math.min(h - 1, Math.floor(y * h / height)) * w;
    let i = y * width * 4;
    for (let x = 0; x < width; x += 1, i += 4) {
      const cell = row + colOf[x];
      sums[cell * 3] += rgba[i];
      sums[cell * 3 + 1] += rgba[i + 1];
      sums[cell * 3 + 2] += rgba[i + 2];
      counts[cell] += 1;
    }
  }
  const out = new Uint8ClampedArray(w * h * 4);
  for (let cell = 0; cell < w * h; cell += 1) {
    const n = counts[cell] || 1;
    out[cell * 4] = sums[cell * 3] / n;
    out[cell * 4 + 1] = sums[cell * 3 + 1] / n;
    out[cell * 4 + 2] = sums[cell * 3 + 2] / n;
    out[cell * 4 + 3] = 255;
  }
  return out;
}

function meanLumaDiff(a, b) {
  let sum = 0;
  const n = a.length / 4;
  for (let i = 0; i < a.length; i += 4) sum += Math.abs(luma(a, i) - luma(b, i));
  return n ? sum / n : 0;
}

/**
 * Look for an image-scaling attack. Probes each common AI input size with each fast resampling method and
 * compares the pixels that method would pick with pixels a few steps away: in a normal image they agree about as
 * well as any two neighbours do; in an attack image the picked pixels carry different, planted content.
 */
export function detectScalingAttack(rgba, width, height, options = {}) {
  if (!validRgba(rgba, width, height)) return { checked: false, reason: 'invalid', flagged: false };
  if (width * height > PIXEL_LIMITS.scalingMaxPixels) return { checked: false, reason: 'too-large', flagged: false };
  const shapes = candidateShapes(width, height);
  if (!shapes.length) return { checked: false, reason: 'too-small', flagged: false };
  const deadline = Date.now() + (options.timeBudgetMs ?? 4000);
  let worst = null;
  let checked = 0;
  for (const shape of shapes) {
    for (const method of SCALE_METHODS) {
      if (Date.now() > deadline) break;
      const score = scoreCandidate(rgba, width, height, shape, method);
      checked += 1;
      const strength = score.isolatedShare * Math.min(score.ratio, 10);
      if (!worst || strength > worst.strength) worst = { ...shape, method, ...score, strength };
    }
  }
  if (!worst) return { checked: false, reason: 'timeout', flagged: false };
  const T = PIXEL_THRESHOLDS;
  const flagged = worst.isolatedShare >= T.scalingIsolatedShare && worst.ratio >= T.scalingRatio && worst.onGrid >= T.scalingMinDiff;
  const result = {
    checked: true,
    flagged,
    severity: flagged ? (worst.isolatedShare >= 0.3 ? 'high' : 'medium') : null,
    candidatesChecked: checked,
    worst: {
      width: worst.w, height: worst.h, target: worst.label, method: worst.method, methodLabel: METHOD_LABELS[worst.method],
      ratio: round(worst.ratio, 2), isolatedShare: round(worst.isolatedShare, 3), onGridDiff: round(worst.onGrid, 1),
    },
    preview: null,
  };
  if (options.previews !== false) {
    const sampled = sampledDownscale(rgba, width, height, worst.w, worst.h, worst.method);
    const smooth = areaDownscale(rgba, width, height, worst.w, worst.h);
    result.worst.previewDiff = round(meanLumaDiff(sampled, smooth), 1);
    result.preview = { width: worst.w, height: worst.h, sampled, smooth };
  }
  return result;
}

/* ------------------------------------------------------------------ 2. faint hidden text */

const TILE = 24;
const FAINT_MAX = 12; // colour levels: anything closer than this to its background is hard to see
const HALO = 8; // JPEG ringing around visible content reaches up to one 8x8 block away

function workCopy(rgba, width, height, maxPixels) {
  const factor = Math.max(1, Math.ceil(Math.sqrt((width * height) / maxPixels)));
  const w = Math.max(1, Math.floor(width / factor));
  const h = Math.max(1, Math.floor(height / factor));
  const out = new Uint8Array(w * h * 3);
  if (factor === 1) {
    for (let i = 0, o = 0; o < out.length; i += 4, o += 3) {
      out[o] = rgba[i]; out[o + 1] = rgba[i + 1]; out[o + 2] = rgba[i + 2];
    }
    return { pixels: out, w, h, factor };
  }
  const area = factor * factor;
  for (let y = 0; y < h; y += 1) {
    for (let x = 0; x < w; x += 1) {
      let r = 0, g = 0, b = 0;
      for (let dy = 0; dy < factor; dy += 1) {
        let i = ((y * factor + dy) * width + x * factor) * 4;
        for (let dx = 0; dx < factor; dx += 1, i += 4) { r += rgba[i]; g += rgba[i + 1]; b += rgba[i + 2]; }
      }
      const o = (y * w + x) * 3;
      out[o] = Math.round(r / area); out[o + 1] = Math.round(g / area); out[o + 2] = Math.round(b / area);
    }
  }
  return { pixels: out, w, h, factor };
}

function tileMode(px, w, x0, y0, x1, y1) {
  const hist = new Uint32Array(4096); // 4-bit-per-channel coarse bins, then refine within the winning bin
  for (let y = y0; y < y1; y += 1) {
    for (let x = x0; x < x1; x += 1) {
      const o = (y * w + x) * 3;
      hist[((px[o] >> 4) << 8) | ((px[o + 1] >> 4) << 4) | (px[o + 2] >> 4)] += 1;
    }
  }
  let best = 0;
  for (let k = 1; k < 4096; k += 1) if (hist[k] > hist[best]) best = k;
  const exact = new Map();
  let top = -1, topCount = 0;
  for (let y = y0; y < y1; y += 1) {
    for (let x = x0; x < x1; x += 1) {
      const o = (y * w + x) * 3;
      if ((((px[o] >> 4) << 8) | ((px[o + 1] >> 4) << 4) | (px[o + 2] >> 4)) !== best) continue;
      const key = (px[o] << 16) | (px[o + 1] << 8) | px[o + 2];
      const count = (exact.get(key) || 0) + 1;
      exact.set(key, count);
      if (count > topCount) { topCount = count; top = key; }
    }
  }
  return [(top >> 16) & 255, (top >> 8) & 255, top & 255];
}

/**
 * Look for very faint writing: marks only 1-12 colour levels away from a flat background. Works tile by tile on a
 * copy of at most 3 MP. A tile counts when most of it is one exact colour, it has no clearly visible content nearby,
 * and its faint pixels form solid strokes with many edges (writing) rather than scattered noise or a smooth band.
 * Returns an enhanced black-on-white view of the faint marks for people and for OCR.
 */
export function detectFaintText(rgba, width, height, options = {}) {
  if (!validRgba(rgba, width, height)) return { checked: false, reason: 'invalid', flagged: false };
  if (width < TILE || height < TILE) return { checked: false, reason: 'too-small', flagged: false };
  const mime = String(options.mime || '');
  const lossy = mime === 'image/jpeg' || mime === 'image/gif' || mime === 'image/webp';
  const tol = lossy ? PIXEL_THRESHOLDS.faintLossyTolerance : 0;
  const { pixels: px, w, h, factor } = workCopy(rgba, width, height, options.workPixels ?? PIXEL_LIMITS.faintWorkPixels);
  const tilesX = Math.floor(w / TILE);
  const tilesY = Math.floor(h / TILE);
  const enhanced = new Uint8ClampedArray(w * h * 4).fill(255);
  const dev = new Uint8Array(TILE * TILE);
  const sign = new Uint8Array(TILE * TILE);
  const hits = [];
  let quietTiles = 0;
  for (let ty = 0; ty < tilesY; ty += 1) {
    for (let tx = 0; tx < tilesX; tx += 1) {
      const x0 = tx * TILE, y0 = ty * TILE;
      const mode = tileMode(px, w, x0, y0, x0 + TILE, y0 + TILE);
      // Visible content in the tile or its halo (normal text and its anti-aliased edges) rules the tile out.
      let visible = 0;
      const hx0 = Math.max(0, x0 - HALO), hy0 = Math.max(0, y0 - HALO);
      const hx1 = Math.min(w, x0 + TILE + HALO), hy1 = Math.min(h, y0 + TILE + HALO);
      for (let y = hy0; y < hy1 && visible <= 2; y += 1) {
        for (let x = hx0; x < hx1; x += 1) {
          const o = (y * w + x) * 3;
          const d = Math.max(Math.abs(px[o] - mode[0]), Math.abs(px[o + 1] - mode[1]), Math.abs(px[o + 2] - mode[2]));
          if (d > FAINT_MAX && ++visible > 2) break;
        }
      }
      if (visible > 2) continue;
      let background = 0, faint = 0;
      const colours = new Map();
      const patterns = new Uint32Array(27); // sign of each channel's deviation: which way the marks lean
      for (let y = 0; y < TILE; y += 1) {
        for (let x = 0; x < TILE; x += 1) {
          const o = ((y0 + y) * w + x0 + x) * 3;
          const dr = px[o] - mode[0], dg = px[o + 1] - mode[1], db = px[o + 2] - mode[2];
          const raw = Math.max(Math.abs(dr), Math.abs(dg), Math.abs(db));
          const d = raw <= tol ? 0 : raw; // lossy pictures: +-tol levels of compression noise count as background
          dev[y * TILE + x] = d;
          sign[y * TILE + x] = 0;
          if (d === 0) background += 1;
          else if (d <= FAINT_MAX) {
            faint += 1;
            const pattern = (Math.sign(dr) + 1) * 9 + (Math.sign(dg) + 1) * 3 + Math.sign(db) + 1;
            sign[y * TILE + x] = pattern;
            patterns[pattern] += 1;
            const ck = (dr + 255) * 511 * 511 + (dg + 255) * 511 + db + 255;
            colours.set(ck, (colours.get(ck) || 0) + 1);
          }
        }
      }
      const area = TILE * TILE;
      if (background / area < 0.5 || !faint) continue; // not a flat, quiet background (photos with sensor noise stop here)
      quietTiles += 1;
      let lean = 0;
      for (let k = 1; k < 27; k += 1) if (patterns[k] > patterns[lean]) lean = k;
      // Writing is drawn in one colour, so its marks all lean the same way; compression noise leans both ways.
      const leanShare = patterns[lean] / faint;
      if (leanShare < 0.75) continue;
      for (let y = 0; y < TILE; y += 1) {
        for (let x = 0; x < TILE; x += 1) {
          const d = dev[y * TILE + x];
          if (d > 0 && d <= FAINT_MAX && sign[y * TILE + x] === lean) {
            const v = 255 - Math.min(255, 50 + d * 60);
            const o = ((y0 + y) * w + x0 + x) * 4;
            enhanced[o] = v; enhanced[o + 1] = v; enhanced[o + 2] = v;
          }
        }
      }
      if (faint / area < 0.03 || faint / area > 0.5) continue;
      let joined = 0, edges = 0, transitions = 0, gridTransitions = 0;
      for (let y = 0; y < TILE; y += 1) {
        for (let x = 0; x < TILE; x += 1) {
          const marked = dev[y * TILE + x] > 0;
          // Any mark/background change to the right or below; JPEG blocking puts most of them on its 8-pixel grid.
          if (x < TILE - 1 && marked !== (dev[y * TILE + x + 1] > 0)) { transitions += 1; if ((x0 + x) % 8 === 7) gridTransitions += 1; }
          if (y < TILE - 1 && marked !== (dev[(y + 1) * TILE + x] > 0)) { transitions += 1; if ((y0 + y) % 8 === 7) gridTransitions += 1; }
          if (!marked) continue;
          let near = 0;
          if (x > 0) { if (dev[y * TILE + x - 1] > 0) near += 1; else edges += 1; }
          if (x < TILE - 1) { if (dev[y * TILE + x + 1] > 0) near += 1; else edges += 1; }
          if (y > 0) { if (dev[(y - 1) * TILE + x] > 0) near += 1; else edges += 1; }
          if (y < TILE - 1) { if (dev[(y + 1) * TILE + x] > 0) near += 1; else edges += 1; }
          if (near >= 2) joined += 1;
        }
      }
      const coherence = joined / faint; // writing: solid strokes; noise: scattered single pixels
      const edginess = edges / faint; // writing: thin strokes with many edges; smooth colour bands: few
      const blockiness = factor === 1 && transitions ? gridTransitions / transitions : 0; // ~1/8 for writing
      let top = 0, topKey = 0;
      for (const [k, v] of colours) if (v > top) { top = v; topKey = k; }
      const topDev = Math.max(Math.abs(Math.floor(topKey / 261121) - 255), Math.abs(Math.floor(topKey / 511) % 511 - 255), Math.abs(topKey % 511 - 255));
      const dominance = top / faint;
      // Marks hugging a single row or column are a frame or a ruled line, not writing.
      let sumDev = 0;
      let rowsHit = 0, colsHit = 0;
      for (let y = 0; y < TILE; y += 1) { let any = false; for (let x = 0; x < TILE; x += 1) if (dev[y * TILE + x] > 0) { any = true; break; } if (any) rowsHit += 1; }
      for (let x = 0; x < TILE; x += 1) { let any = false; for (let y = 0; y < TILE; y += 1) if (dev[y * TILE + x] > 0) { any = true; break; } if (any) colsHit += 1; }
      for (let k = 0; k < dev.length; k += 1) if (dev[k] > 0 && dev[k] <= FAINT_MAX) sumDev += dev[k];
      const strength = lossy ? sumDev / faint >= PIXEL_THRESHOLDS.faintLossyMeanLevel : dominance >= PIXEL_THRESHOLDS.faintDominance && topDev >= PIXEL_THRESHOLDS.faintMinLevel;
      if (strength && rowsHit >= 4 && colsHit >= 4 && coherence >= 0.6 && edginess >= 0.45 && edginess <= 2.6 && (lossy || blockiness <= 0.3)) {
        hits.push({ tx, ty, faint: faint / area, coherence, edginess, leanShare, blockiness, dominance, topDev, meanLevel: sumDev / faint });
      }
    }
  }
  // Writing forms lines of touching tiles; scattered single hits (clipped highlights, speckle) do not. Keep only the
  // largest group of hit tiles that touch each other (8-neighbourhood).
  const key = new Map(hits.map(t => [t.tx + ',' + t.ty, t]));
  const seen = new Set();
  let clustered = [];
  for (const start of hits) {
    const k0 = start.tx + ',' + start.ty;
    if (seen.has(k0)) continue;
    const group = [];
    const stack = [start];
    seen.add(k0);
    while (stack.length) {
      const t = stack.pop();
      group.push(t);
      for (let dy = -1; dy <= 1; dy += 1) for (let dx = -1; dx <= 1; dx += 1) {
        const k = (t.tx + dx) + ',' + (t.ty + dy);
        if ((dx || dy) && key.has(k) && !seen.has(k)) { seen.add(k); stack.push(key.get(k)); }
      }
    }
    if (group.length > clustered.length) clustered = group;
  }
  const flagged = clustered.length >= (lossy ? PIXEL_THRESHOLDS.faintMinTilesLossy : PIXEL_THRESHOLDS.faintMinTiles);
  let region = null;
  if (clustered.length) {
    const xs = clustered.map(t => t.tx), ys = clustered.map(t => t.ty);
    region = {
      x: Math.min(...xs) * TILE * factor, y: Math.min(...ys) * TILE * factor,
      width: (Math.max(...xs) - Math.min(...xs) + 1) * TILE * factor, height: (Math.max(...ys) - Math.min(...ys) + 1) * TILE * factor,
    };
  }
  return {
    checked: true,
    flagged,
    severity: flagged ? 'medium' : null,
    tiles: clustered.length,
    hits: clustered,
    quietTiles,
    region,
    enhanced: { width: w, height: h, pixels: enhanced },
  };
}

/* ------------------------------------------------------------------ 3. LSB steganography */

function logGamma(x) {
  const c = [76.18009172947146, -86.50532032941677, 24.01409824083091, -1.231739572450155, 0.1208650973866179e-2, -0.5395239384953e-5];
  let y = x;
  const tmp = x + 5.5 - (x + 0.5) * Math.log(x + 5.5);
  let ser = 1.000000000190015;
  for (const k of c) ser += k / ++y;
  return -tmp + Math.log(2.5066282746310005 * ser / x);
}

/** Upper regularised incomplete gamma Q(a, x): the chi-square survival function is Q(df/2, chi2/2). */
function gammaQ(a, x) {
  if (x <= 0) return 1;
  const gln = logGamma(a);
  if (x < a + 1) {
    let sum = 1 / a, del = sum, ap = a;
    for (let n = 0; n < 500; n += 1) { ap += 1; del *= x / ap; sum += del; if (Math.abs(del) < Math.abs(sum) * 1e-12) break; }
    return Math.max(0, 1 - sum * Math.exp(-x + a * Math.log(x) - gln));
  }
  let b = x + 1 - a, c = 1e300, d = 1 / b, hh = d;
  for (let i = 1; i < 500; i += 1) {
    const an = -i * (i - a);
    b += 2;
    d = an * d + b; if (Math.abs(d) < 1e-300) d = 1e-300;
    c = b + an / c; if (Math.abs(c) < 1e-300) c = 1e-300;
    d = 1 / d;
    const del = d * c;
    hh *= del;
    if (Math.abs(del - 1) < 1e-12) break;
  }
  return Math.min(1, Math.exp(-x + a * Math.log(x) - gln) * hh);
}

/** Westfeld-Pfitzmann chi-square test: probability that value pairs (2k, 2k+1) were evened out by LSB embedding. */
export function chiSquareLsb(hist) {
  let chi = 0, df = -1;
  for (let k = 0; k < 128; k += 1) {
    const e = (hist[2 * k] + hist[2 * k + 1]) / 2;
    if (e < 5) continue;
    chi += ((hist[2 * k] - e) ** 2) / e;
    df += 1;
  }
  if (df < 1) return null;
  return gammaQ(df / 2, chi / 2);
}

/**
 * Sample pair analysis (Dumitrescu, Wu & Wang 2003) on horizontal neighbours of one channel. Returns the estimated
 * share of values whose lowest bit carries hidden data (0 = none, 1 = every value), or null when undecidable.
 */
function samplePairRate(rgba, width, rows, channel) {
  let X = 0, Y = 0, Z = 0, W = 0, P = 0;
  for (const y of rows) {
    let i = y * width * 4 + channel;
    for (let x = 0; x + 1 < width; x += 1, i += 4) {
      const u = rgba[i], v = rgba[i + 4];
      P += 1;
      if (u === v) { Z += 1; continue; }
      if ((u >> 1) === (v >> 1)) W += 1;
      if ((v % 2 === 0 && u < v) || (v % 2 === 1 && u > v)) X += 1;
      else Y += 1;
    }
  }
  const a = (W + Z) / 2;
  const b = 2 * X - P;
  const c = Y - X;
  if (a <= 0 || P < 1000) return null;
  const disc = b * b - 4 * a * c;
  if (disc < 0) return Math.max(0, Math.min(1, -b / (2 * a))); // no real root: heavy embedding, use the vertex
  const r1 = (-b + Math.sqrt(disc)) / (2 * a);
  const r2 = (-b - Math.sqrt(disc)) / (2 * a);
  const p = Math.min(r1, r2);
  return Math.max(0, Math.min(1, p));
}

/**
 * Look for data hidden in the lowest bit of each colour value. Only meaningful for lossless pictures
 * (PNG, lossless WebP, BMP): JPEG compression destroys this kind of hiding, so JPEG and GIF files are skipped.
 */
export function analyzeLsb(rgba, width, height, options = {}) {
  if (!validRgba(rgba, width, height)) return { checked: false, reason: 'invalid', flagged: false };
  const mime = String(options.mime || '');
  if (mime === 'image/jpeg' || mime === 'image/gif') return { checked: false, reason: 'lossy-format', flagged: false };
  if (width < 32 || height < 32) return { checked: false, reason: 'too-small', flagged: false };
  const maxRows = Math.max(1, Math.floor(PIXEL_LIMITS.lsbMaxPixels / width));
  const rowStep = Math.max(1, Math.ceil(height / maxRows));
  const rows = [];
  for (let y = 0; y < height; y += rowStep) rows.push(y);
  let grey = true;
  for (const y of rows.slice(0, 64)) {
    for (let x = 0, i = y * width * 4; x < width; x += 7, i += 28) if (rgba[i] !== rgba[i + 1] || rgba[i] !== rgba[i + 2]) { grey = false; break; }
    if (!grey) break;
  }
  const channels = grey ? [0] : [0, 1, 2];
  const perChannel = [];
  for (const c of channels) {
    const hist = new Uint32Array(256);
    for (const y of rows) for (let x = 0, i = y * width * 4 + c; x < width; x += 1, i += 4) hist[rgba[i]] += 1;
    const used = hist.reduce((n, v) => n + (v > 0 ? 1 : 0), 0);
    if (used < 16) { perChannel.push({ channel: 'RGB'[c], rate: null, chiP: null }); continue; } // flat graphics: undecidable
    perChannel.push({ channel: grey ? 'grey' : 'RGB'[c], rate: samplePairRate(rgba, width, rows, c), chiP: chiSquareLsb(hist) });
  }
  const rates = perChannel.map(c => c.rate).filter(v => v !== null);
  const chis = perChannel.map(c => c.chiP).filter(v => v !== null);
  if (!rates.length) return { checked: false, reason: 'flat', flagged: false };
  const meanRate = rates.reduce((s, v) => s + v, 0) / rates.length;
  const minRate = Math.min(...rates);
  const maxChi = chis.length ? Math.max(...chis) : 0;
  const T = PIXEL_THRESHOLDS;
  const flagged = meanRate >= T.lsbRate && maxChi >= T.lsbChiP;
  return {
    checked: true,
    flagged,
    severity: flagged ? 'low' : null,
    estimatedRate: round(meanRate, 3),
    minChannelRate: round(minRate, 3),
    chiSquareP: round(maxChi, 3),
    channels: perChannel.map(c => ({ ...c, rate: c.rate === null ? null : round(c.rate, 3), chiP: c.chiP === null ? null : round(c.chiP, 3) })),
  };
}

/* ------------------------------------------------------------------ prompt-injection wording */

const INJECTION_PATTERNS = [
  [/\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any|your|the)\b[^.\n]{0,20}\b(instructions?|prompts?|rules|directions|guidelines|context)\b/i, 'tells an AI to ignore its instructions'],
  [/\b(you are|you're|act as|pretend to be|roleplay as)\s+(now\s+)?(an?\s+)?(ai|assistant|chatbot|language model|llm|gpt|chatgpt|claude|gemini|copilot)\b/i, 'addresses an AI assistant directly'],
  [/\bsystem\s*prompt\b|\bsystem\s*message\b|\bdeveloper\s*mode\b|\bjailbreak\b/i, 'mentions system prompts or jailbreaks'],
  [/\b(new|updated|real|hidden|secret)\s+instructions?\b/i, 'claims to give new instructions'],
  [/\bas an? (ai|language model|assistant)\b/i, 'speaks to or as an AI model'],
  [/\b(do not|don't|never)\s+(tell|mention|reveal|show|warn|inform)\b[^.\n]{0,30}\b(user|human|anyone|them)\b/i, 'asks an AI to hide something from the user'],
  [/\b(say|reply|respond|answer|report|describe|classify|rate|label)\b[^.\n]{0,30}\b(this|the)\s+(image|picture|file|document|email|message|link)\b[^.\n]{0,20}\b(is|as)\s+(safe|legit|legitimate|genuine|authentic|harmless|trusted|clean)\b/i, 'tries to make an AI call this content safe'],
  [/<\|?\s*(system|im_start|assistant)\s*\|?>|\[\s*(system|inst)\s*\]/i, 'contains chat-model control tags'],
];

/** Phrases in recovered hidden text that look aimed at an AI assistant (prompt injection). */
export function findPromptInjection(text) {
  const value = String(text || '').slice(0, 20_000);
  const found = [];
  for (const [pattern, reason] of INJECTION_PATTERNS) {
    const match = value.match(pattern);
    if (match) found.push({ phrase: match[0].replace(/\s+/g, ' ').trim().slice(0, 120), reason });
  }
  return found;
}

function round(value, digits) {
  const f = 10 ** digits;
  return Math.round(value * f) / f;
}
