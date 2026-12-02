import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const css = readFileSync(new URL('../src/app/design-system.css', import.meta.url), 'utf8');
const finalPass = css.slice(css.lastIndexOf('/* Final SATARK x arcade pass:'));

test('final design pass keeps arcade texture while restoring SATARK midnight and lime colors', () => {
  assert.match(finalPass, /--bg:\s*#080b12/);
  assert.match(finalPass, /--accent:\s*#c9f36b/);
  assert.match(finalPass, /--primary:\s*#c9f36b/);
  assert.match(finalPass, /background-size:\s*36px 36px/);
  assert.match(finalPass, /h1,[\s\S]*?font-family:\s*var\(--font\)/);
  assert.match(finalPass, /body::after\s*\{\s*opacity:\s*\.035/);
  assert.doesNotMatch(finalPass, /\.dot-pattern\s*\{\s*display:\s*none/);
  assert.doesNotMatch(finalPass, /\.border-beam::before[\s\S]*?display:\s*none/);
});

test('browser chrome follows SATARK midnight instead of the retired neutral theme', () => {
  const layout = readFileSync(new URL('../src/app/layout.tsx', import.meta.url), 'utf8');
  assert.match(layout, /themeColor:\s*'#080b12'/);
});
