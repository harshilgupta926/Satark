import { copyFile, cp, mkdir, readdir, rm, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const publicRoot = path.join(root, 'public', 'satark-ocr');
const coreRoot = path.join(root, 'node_modules', 'tesseract.js-core');
const engRoot = path.join(root, 'node_modules', '@tesseract.js-data', 'eng', '4.0.0_best_int');
const coreDestination = path.join(publicRoot, 'core');

await mkdir(publicRoot, { recursive: true });
await mkdir(path.join(publicRoot, 'lang', '4.0.0_best_int'), { recursive: true });

// Tesseract.js 7 selects a core build at runtime (including relaxed-SIMD
// variants) and each generated loader may fetch a sibling .wasm binary.
// Copy the complete package directory instead of maintaining a brittle list
// of JavaScript loaders that can silently omit a required WASM payload.
const coreEntries = await readdir(coreRoot);
const coreLoaders = coreEntries.filter(name => /^tesseract-core.*\.wasm\.js$/.test(name));
if (coreLoaders.length === 0) {
  throw new Error('No Tesseract WASM core loaders were found in tesseract.js-core.');
}
for (const loader of coreLoaders) {
  const wasmName = loader.slice(0, -'.js'.length);
  const wasmPath = path.join(coreRoot, wasmName);
  try {
    await stat(wasmPath);
  } catch {
    throw new Error(`Tesseract core loader ${loader} is missing its sibling WASM binary ${wasmName}.`);
  }
}

await rm(coreDestination, { recursive: true, force: true });
await cp(coreRoot, coreDestination, { recursive: true });
await copyFile(path.join(root, 'node_modules', 'tesseract.js', 'dist', 'worker.min.js'), path.join(publicRoot, 'worker.min.js'));
await copyFile(path.join(engRoot, 'eng.traineddata.gz'), path.join(publicRoot, 'lang', '4.0.0_best_int', 'eng.traineddata.gz'));
await copyFile(path.join(root, 'node_modules', 'tesseract.js', 'LICENSE.md'), path.join(publicRoot, 'LICENSE.tesseract.js'));
await copyFile(path.join(coreRoot, 'LICENSE'), path.join(publicRoot, 'LICENSE.tesseract.js-core'));
console.log(`Prepared same-origin Tesseract.js worker, ${coreLoaders.length} WASM core loaders with matching binaries, and English data.`);
