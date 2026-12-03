import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const css = fs.readFileSync(new URL('../src/app/satark-redesign.css', import.meta.url), 'utf8');
const layout = fs.readFileSync(new URL('../src/app/layout.tsx', import.meta.url), 'utf8');
const navigation = fs.readFileSync(new URL('../src/app/site-header.tsx', import.meta.url), 'utf8');
const atmosphere = fs.readFileSync(new URL('../src/components/arcade-atmosphere.tsx', import.meta.url), 'utf8');

test('SATARK uses the pink-purple synthwave palette and local arcade typography', () => {
  assert.match(css, /--bg:\s*#090714/);
  assert.match(css, /--primary:\s*#ff72b6/);
  assert.match(css, /--violet:\s*#c084fc/);
  assert.match(layout, /@fontsource\/press-start-2p\/400\.css/);
  assert.match(layout, /@fontsource\/vt323\/400\.css/);
  assert.doesNotMatch(css, /fonts\.googleapis\.com/);
});

test('primary navigation stays compact while detail routes remain reachable', () => {
  const links = [...navigation.matchAll(/\{ href: '([^']+)', label: '([^']+)' \}/g)];
  assert.equal(links.length, 4);
  assert.deepEqual(links.map(([, , label]) => label), ['Protect', 'Command', 'Academy', 'Sensor']);
  assert.match(navigation, /toolDetailRoutes\.has\(pathname\)/);
  assert.match(navigation, /pathname === '\/cases' \|\| pathname === '\/reports'/);
});

test('WebGL atmosphere is decorative, reduced-motion aware and pauses hidden tabs', () => {
  assert.match(layout, /<ArcadeAtmosphere \/>/);
  assert.match(atmosphere, /prefers-reduced-motion: reduce/);
  assert.match(atmosphere, /document\.hidden/);
  assert.match(css, /\.arcade-atmosphere/);
  assert.match(css, /pointer-events:\s*none/);
  assert.match(atmosphere, /powerPreference: 'low-power'/);
});

test('mobile navigation closes on Escape and restores focus to its toggle', () => {
  assert.match(navigation, /const mobileToggleRef = useRef<HTMLButtonElement>\(null\)/);
  assert.match(navigation, /event\.key === 'Escape'[\s\S]*?setMobileOpen\(false\)[\s\S]*?mobileToggleRef\.current\?\.focus\(\)/);
  assert.match(navigation, /ref=\{mobileToggleRef\}/);
});

test('global content stacking does not turn the fixed route veil into a flow element', () => {
  assert.match(css, /body\s*>\s*:not\(\.arcade-atmosphere\):not\(\.route-veil\)\s*\{\s*position:\s*relative/);
});


test('OSDHack-inspired CRT finish is decorative, restrained and reduced-motion safe', () => {
  const finish = fs.readFileSync(new URL('../src/app/satark-arcade-finish.css', import.meta.url), 'utf8');
  assert.match(finish, /body::after[\\s\\S]*pointer-events:\\s*none/);
  assert.match(finish, /body::before[\\s\\S]*satark-sync-roll/);
  assert.match(finish, /satark-hero-glint/);
  assert.match(finish, /pipeline-node:hover/);
  assert.match(finish, /prefers-reduced-motion:\\s*reduce/);
  assert.match(finish, /@media \\(max-width:\\s*760px\\)/);
});
