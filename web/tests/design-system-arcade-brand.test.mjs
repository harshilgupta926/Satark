import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const css = readFileSync(new URL('../src/app/satark-redesign.css', import.meta.url), 'utf8');

test('SATARK uses the pink-purple arcade palette and semantic status colors', () => {
  assert.match(css, /color-scheme:\s*dark/);
  assert.match(css, /--bg:\s*#090714/);
  assert.match(css, /--surface:\s*#141027/);
  assert.match(css, /--primary:\s*#ff72b6/);
  assert.match(css, /--violet:\s*#c084fc/);
  assert.match(css, /--ok:\s*#68e6c4/);
  assert.match(css, /--warn:\s*#ffd27a/);
  assert.match(css, /--danger:\s*#ff7798/);
});

test('the arcade redesign includes responsive layouts and reduced-motion support', () => {
  assert.match(css, /@media\s*\(max-width:\s*920px\)/);
  assert.match(css, /@media\s*\(prefers-reduced-motion:\s*reduce\)/);
});

test('browser chrome follows the dark SATARK workspace theme', () => {
  const layout = readFileSync(new URL('../src/app/layout.tsx', import.meta.url), 'utf8');
  assert.match(layout, /themeColor:\s*'#090714'/);
  assert.match(layout, /colorScheme:\s*'dark'/);
  assert.match(layout, /satark-redesign\.css/);
});
