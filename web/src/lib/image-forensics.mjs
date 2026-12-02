/** Calculate the trained image model's pixel-derived features from two same-size RGBA buffers. */
export function extractImageFeatureStats(original, recompressed, grid = 128) {
  if (!Number.isSafeInteger(grid) || grid < 3 || grid > 2048) return null;
  const expected = grid * grid * 4;
  if (!original || !recompressed || original.length !== expected || recompressed.length !== expected) return null;

  const lum = new Float32Array(grid * grid);
  let elaSum = 0;
  let elaSq = 0;
  let elaHighCount = 0;
  let satSum = 0;
  const totalPx = grid * grid;

  for (let i = 0; i < totalPx; i++) {
    const offset = i * 4;
    const r = original[offset], g = original[offset + 1], b = original[offset + 2];
    const dr = Math.abs(r - recompressed[offset]);
    const dg = Math.abs(g - recompressed[offset + 1]);
    const db = Math.abs(b - recompressed[offset + 2]);
    const pxMean = (dr + dg + db) / 3;
    if (pxMean > 12) elaHighCount++;
    elaSum += dr + dg + db;
    elaSq += dr * dr + dg * dg + db * db;
    lum[i] = 0.299 * r + 0.587 * g + 0.114 * b;
    const cmax = Math.max(r, g, b), cmin = Math.min(r, g, b);
    satSum += cmax > 0 ? (cmax - cmin) / cmax : 0;
  }

  const elaCount = totalPx * 3;
  const elaMean = elaSum / elaCount;
  const elaStd = Math.sqrt(Math.max(0, elaSq / elaCount - elaMean * elaMean));
  let lapSum = 0, lapSq = 0, lapN = 0;
  for (let y = 1; y < grid - 1; y++) {
    for (let x = 1; x < grid - 1; x++) {
      const i = y * grid + x;
      const value = Math.abs(4 * lum[i] - lum[i - grid] - lum[i + grid] - lum[i - 1] - lum[i + 1]);
      lapSum += value;
      lapSq += value * value;
      lapN++;
    }
  }
  const lapMean = lapSum / lapN;
  const lapStd = Math.sqrt(Math.max(0, lapSq / lapN - lapMean * lapMean));
  let flatCount = 0;
  const flatDenominator = grid * (grid - 1);
  for (let y = 0; y < grid; y++) {
    for (let x = 0; x < grid - 1; x++) {
      if (Math.abs(lum[y * grid + x + 1] - lum[y * grid + x]) < 2) flatCount++;
    }
  }

  return {
    elaMean,
    elaStd,
    elaHighRatio: elaHighCount / totalPx,
    lapMean,
    lapStd,
    flatRatio: flatCount / flatDenominator,
    satMean: satSum / totalPx,
  };
}
