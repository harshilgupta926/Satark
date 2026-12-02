import { copyFile, mkdir } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const publicRoot = path.join(root, 'public', 'satark-ocr');
const coreRoot = path.join(root, 'node_modules', 'tesseract.js-core');
const engRoot = path.join(root, 'node_modules', '@tesseract.js-data', 'eng', '4.0.0_best_int');
const coreNames = [
  'tesseract-core-relaxedsimd-lstm.wasm.js',
  'tesseract-core-simd-lstm.wasm.js',
  'tesseract-core-lstm.wasm.js',
];

await mkdir(path.join(publicRoot, 'core'), { recursive: true });
await mkdir(path.join(publicRoot, 'lang', '4.0.0_best_int'), { recursive: true });
await copyFile(path.join(root, 'node_modules', 'tesseract.js', 'dist', 'worker.min.js'), path.join(publicRoot, 'worker.min.js'));
for (const name of coreNames) await copyFile(path.join(coreRoot, name), path.join(publicRoot, 'core', name));
await copyFile(path.join(engRoot, 'eng.traineddata.gz'), path.join(publicRoot, 'lang', '4.0.0_best_int', 'eng.traineddata.gz'));
await copyFile(path.join(root, 'node_modules', 'tesseract.js', 'LICENSE.md'), path.join(publicRoot, 'LICENSE.tesseract.js'));
await copyFile(path.join(coreRoot, 'LICENSE'), path.join(publicRoot, 'LICENSE.tesseract.js-core'));
console.log('Prepared same-origin Tesseract.js worker, WebAssembly cores and English data.');
