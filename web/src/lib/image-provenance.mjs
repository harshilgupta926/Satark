// Pixel features for the image-provenance model. Mirrors ml/image_features.py operation for operation: features are
// integer counts and sums followed by the same fixed divisions, so Python and the browser produce identical values
// for the same RGB pixels. The model reads a centre crop (at most 512 x 512, native resolution, no resampling).

export const CROP = 512;
export const MIN_SIDE = 64;
const TRUNC = 2;

const coocNames = (prefix) => Array.from({ length: 13 }, (_, i) => `${prefix}_${i}`);
export const FEATURE_NAMES = [
  ...coocNames('y1_d1'), ...coocNames('y1_d2'), ...coocNames('y2_d1'), ...coocNames('y2_d2'),
  'y_abs_res', 'y_res_m2', 'y_res_kurt', 'y_res_zero',
  'y_period2', 'y_period4', 'y_period8',
  'rg_abs_res', 'rg_res_zero', 'bg_abs_res', 'bg_res_zero',
  'rg_sign_agree', 'bg_sign_agree',
  'sat_ratio', 'clip_frac',
];

/** Centre crop analysed by the model, aligned to the 8-pixel JPEG grid; null when the image is too small. */
export function provenanceCropBox(width, height) {
  if (!Number.isSafeInteger(width) || !Number.isSafeInteger(height) || width < MIN_SIDE || height < MIN_SIDE) return null;
  const w = Math.min(width, CROP);
  const h = Math.min(height, CROP);
  return { x: Math.floor((width - w) / 16) * 8, y: Math.floor((height - h) / 16) * 8, width: w, height: h };
}

const clampT = (v) => (v < -TRUNC ? -TRUNC : v > TRUNC ? TRUNC : v);
function binOf(a, b) {
  const idx = (clampT(a) + TRUNC) * 5 + (clampT(b) + TRUNC);
  return Math.min(idx, 24 - idx);
}

function residualCooc(p, w, h) {
  const d1 = new Array(13).fill(0);
  const d2 = new Array(13).fill(0);
  for (let y = 0; y < h; y++) {
    const o = y * w;
    for (let x = 1; x < w - 1; x++) d1[binOf(p[o + x] - p[o + x - 1], p[o + x + 1] - p[o + x])]++;
    for (let x = 0; x + 3 < w; x++) {
      const e0 = p[o + x] - 2 * p[o + x + 1] + p[o + x + 2];
      const e1 = p[o + x + 1] - 2 * p[o + x + 2] + p[o + x + 3];
      d2[binOf(e0, e1)]++;
    }
  }
  for (let y = 1; y < h - 1; y++) {
    for (let x = 0; x < w; x++) {
      const i = y * w + x;
      d1[binOf(p[i] - p[i - w], p[i + w] - p[i])]++;
    }
  }
  for (let y = 0; y + 3 < h; y++) {
    for (let x = 0; x < w; x++) {
      const i = y * w + x;
      const e0 = p[i] - 2 * p[i + w] + p[i + 2 * w];
      const e1 = p[i + w] - 2 * p[i + 2 * w] + p[i + 3 * w];
      d2[binOf(e0, e1)]++;
    }
  }
  let t1 = 0;
  let t2 = 0;
  for (let k = 0; k < 13; k++) { t1 += d1[k]; t2 += d2[k]; }
  return [d1.map((c) => c / t1), d2.map((c) => c / t2)];
}

function half(p, w, h) {
  const hw = Math.floor(w / 2);
  const hh = Math.floor(h / 2);
  const out = new Int32Array(hw * hh);
  for (let y = 0; y < hh; y++) {
    for (let x = 0; x < hw; x++) {
      const i = 2 * y * w + 2 * x;
      out[y * hw + x] = (p[i] + p[i + w] + p[i + 1] + p[i + w + 1]) >> 2;
    }
  }
  return { p: out, w: hw, h: hh };
}

function cv(values) {
  const n = values.length;
  let mean = 0;
  for (const v of values) mean += v;
  mean /= n;
  if (mean <= 0) return 0;
  let variance = 0;
  for (const v of values) variance += (v - mean) * (v - mean);
  return Math.sqrt(variance / n) / mean;
}

const clamp255 = (v) => (v < -255 ? -255 : v > 255 ? 255 : v);

/**
 * Features for the centre-crop pixels returned by provenanceCropBox (RGBA, 4 bytes per pixel, row-major).
 * Returns an array in FEATURE_NAMES order, or null for invalid input.
 */
export function extractProvenanceFeatures(rgba, width, height) {
  if (!rgba || !Number.isSafeInteger(width) || !Number.isSafeInteger(height) ||
      width < MIN_SIDE || height < MIN_SIDE || width > CROP || height > CROP || rgba.length !== width * height * 4) return null;
  const n = width * height;
  const r = new Int32Array(n);
  const g = new Int32Array(n);
  const b = new Int32Array(n);
  const yPlane = new Int32Array(n);
  for (let i = 0; i < n; i++) {
    r[i] = rgba[4 * i]; g[i] = rgba[4 * i + 1]; b[i] = rgba[4 * i + 2];
    yPlane[i] = (77 * r[i] + 150 * g[i] + 29 * b[i]) >> 8;
  }
  const feats = [];
  const small = half(yPlane, width, height);
  for (const [p, w, h] of [[yPlane, width, height], [small.p, small.w, small.h]]) {
    const [d1, d2] = residualCooc(p, w, h);
    feats.push(...d1, ...d2);
  }

  // Second-order luminance residual moments (horizontal + vertical, clipped to +/-255).
  let count = 0, s1 = 0, s2 = 0, s4 = 0, zeros = 0;
  const addMoment = (e) => {
    const c = clamp255(e);
    count++; s1 += Math.abs(c); s2 += c * c; s4 += c * c * c * c; if (c === 0) zeros++;
  };
  const rw = width - 2;
  const absH = new Int32Array(height * rw);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < rw; x++) {
      const i = y * width + x;
      const e = yPlane[i] - 2 * yPlane[i + 1] + yPlane[i + 2];
      addMoment(e);
      absH[y * rw + x] = Math.min(Math.abs(clamp255(e)), 64);
    }
  }
  for (let y = 0; y + 2 < height; y++) {
    for (let x = 0; x < width; x++) {
      const i = y * width + x;
      addMoment(yPlane[i] - 2 * yPlane[i + width] + yPlane[i + 2 * width]);
    }
  }
  const m2 = s2 / count;
  const m4 = s4 / count;
  feats.push(s1 / count, m2, m2 > 0 ? m4 / (m2 * m2) : 0, zeros / count);

  for (const period of [2, 4, 8]) {
    const totals = new Array(period * period).fill(0);
    const counts = new Array(period * period).fill(0);
    for (let y = 0; y < height; y++) {
      for (let x = 0; x < rw; x++) {
        const k = (y % period) * period + ((x + 1) % period);
        totals[k] += absH[y * rw + x];
        counts[k]++;
      }
    }
    feats.push(cv(totals.map((t, k) => t / counts[k])));
  }

  const hres = (p, i) => p[i] - 2 * p[i + 1] + p[i + 2];
  for (const other of [r, b]) {
    let abs = 0, zero = 0;
    for (let y = 0; y < height; y++) {
      for (let x = 0; x < rw; x++) {
        const i = y * width + x;
        const e = (other[i] - g[i]) - 2 * (other[i + 1] - g[i + 1]) + (other[i + 2] - g[i + 2]);
        abs += Math.abs(e);
        if (e === 0) zero++;
      }
    }
    feats.push(abs / (height * rw), zero / (height * rw));
  }

  for (const other of [r, b]) {
    let both = 0, agree = 0;
    for (let y = 0; y < height; y++) {
      for (let x = 0; x < rw; x++) {
        const i = y * width + x;
        const a = hres(other, i);
        const c = hres(g, i);
        if (a !== 0 && c !== 0) { both++; if ((a > 0) === (c > 0)) agree++; }
      }
    }
    feats.push(both ? agree / both : 0);
  }

  let maxSum = 0, spreadSum = 0, clipped = 0;
  for (let i = 0; i < n; i++) {
    const mx = Math.max(r[i], g[i], b[i]);
    const mn = Math.min(r[i], g[i], b[i]);
    maxSum += mx; spreadSum += mx - mn;
    if (mx === 255 || mn === 0) clipped++;
  }
  feats.push(maxSum ? spreadSum / maxSum : 0, clipped / n);
  return feats;
}
