/** Score one frame's provenance features; failures become 'unavailable', never a low-risk default. */
export async function imageFrameAdvisory(features, loadScorer = () => import('./learned-models.mjs')) {
  try {
    const { scoreImage } = await loadScorer();
    const result = scoreImage(features);
    if (!result || !['low', 'elevated', 'high'].includes(result.band) || !Number.isFinite(result.score)) {
      return { band: 'unavailable', score: null };
    }
    return { band: result.band, score: result.score };
  } catch {
    return { band: 'unavailable', score: null };
  }
}

function bandFor(score, thresholds) {
  return score >= thresholds.high ? 'high' : score >= thresholds.elevated ? 'elevated' : 'low';
}

/**
 * Combine per-frame scores into the highest and median frame score. Frames without a score are ignored; with no
 * scored frames the result is unavailable.
 */
export function combineFrameScores(frames, thresholds) {
  const scores = (Array.isArray(frames) ? frames : [])
    .map((frame) => frame?.score)
    .filter((score) => typeof score === 'number' && Number.isFinite(score))
    .sort((a, b) => a - b);
  if (!scores.length || !thresholds) return { scored: 0, max: null, median: null, maxBand: 'unavailable', medianBand: 'unavailable' };
  const mid = Math.floor(scores.length / 2);
  const median = scores.length % 2 ? scores[mid] : (scores[mid - 1] + scores[mid]) / 2;
  const max = scores[scores.length - 1];
  return { scored: scores.length, max, median, maxBand: bandFor(max, thresholds), medianBand: bandFor(median, thresholds) };
}
