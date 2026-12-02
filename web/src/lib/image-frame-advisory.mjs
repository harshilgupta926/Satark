/** Keep optional per-frame image scoring from becoming a low-risk default on failure. */
export async function imageFrameAdvisory(stats, loadScorer = () => import('./learned-models.mjs')) {
  try {
    const { scoreImage } = await loadScorer();
    const result = scoreImage(stats);
    return result && ['low', 'elevated', 'high'].includes(result.band) ? result.band : 'unavailable';
  } catch {
    return 'unavailable';
  }
}
