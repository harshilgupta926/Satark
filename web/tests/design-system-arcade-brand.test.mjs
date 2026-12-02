import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const css = readFileSync(new URL('../src/app/satark-redesign.css', import.meta.url), 'utf8');

test('SATARK uses the refreshed light workspace palette and semantic status colors', () => {
  assert.match(css, /color-scheme:\s*light/);
  assert.match(css, /--bg:\s*#f4f6fa/);
  assert.match(css, /--surface:\s*#ffffff/);
  assert.match(css, /--primary:\s*#465ff5/);
  assert.match(css, /--ok:\s*#16866f/);
  assert.match(css, /--warn:\s*#a86612/);
  assert.match(css, /--danger:\s*#c43d52/);
});

test('the redesign includes responsive layouts and reduced-motion support', () => {
  assert.match(css, /@media\s*\(max-width:\s*920px\)/);
  assert.match(css, /@media\s*\(max-width:\s*700px\)/);
  assert.match(css, /prefers-reduced-motion:\s*reduce/);
});

test('browser chrome follows the light SATARK workspace theme', () => {
  const layout = readFileSync(new URL('../src/app/layout.tsx', import.meta.url), 'utf8');
  assert.match(layout, /themeColor:\s*'#f4f6fa'/);
  assert.match(layout, /colorScheme:\s*'light'/);
  assert.match(layout, /satark-redesign\.css/);
});
