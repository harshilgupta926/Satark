// Static Windows-executable model (satark-pe-static-v1, trained on EMBER2024 feature records; see docs/MODEL_CARDS.md).
// Kept out of learned-models.mjs so its weights load only when File Guard sees a Windows executable.
// The score is an advisory static signal: "low" never means safe. Python reference: ml/pe_features.py + ml/inference.py.
import peModel from './models/pe-static-v1.json' with { type: 'json' };
import { peFeatureVector } from './pe-features.mjs';

export const PE_MODEL = peModel;

/** Raw logit of the exported tree ensemble (same traversal as ml/pe_features.score_gbdt). */
export function scorePeVector(model, features) {
  let score = model.init_logit;
  for (const tree of model.trees) {
    let index = 0;
    let reached = false;
    for (let step = 0; step < tree.length; step++) {
      const node = tree[index];
      if (!Array.isArray(node) || node.length !== 5) throw new Error('Invalid PE model tree node.');
      const [feature, threshold, left, right, value] = node;
      if (feature < 0) { score += value; reached = true; break; }
      if (!Number.isInteger(feature) || feature >= features.length) throw new Error('Invalid PE model feature index.');
      index = features[feature] <= threshold ? left : right;
      if (!Number.isInteger(index) || index < 0 || index >= tree.length) throw new Error('PE model child index is out of range.');
    }
    if (!reached) throw new Error('PE model tree traversal did not reach a leaf.');
  }
  return score;
}

/**
 * Score a Windows PE file from its bytes. Returns null (no signal) when the headers are not a complete PE32/PE32+
 * layout or the file is larger than 64 MiB.
 * @param {ArrayBuffer | Uint8Array} bytes
 * @returns {{ score: number, band: 'low' | 'elevated' | 'high', model: 'pe', version: string } | null}
 */
export function scorePe(bytes) {
  const features = peFeatureVector(bytes);
  if (!features) return null;
  const score = scorePeVector(PE_MODEL, features);
  const band = score >= PE_MODEL.thresholds.high ? 'high' : score >= PE_MODEL.thresholds.elevated ? 'elevated' : 'low';
  return { score, band, model: 'pe', version: PE_MODEL.name };
}
