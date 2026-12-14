import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const css = fs.readFileSync(new URL('../src/app/theme.css', import.meta.url), 'utf8');
const layout = fs.readFileSync(new URL('../src/app/layout.tsx', import.meta.url), 'utf8');
const navigation = fs.readFileSync(new URL('../src/app/site-header.tsx', import.meta.url), 'utf8');
// The product layer is the last section of theme.css; earlier sections hold the arcade background.
const fullTheme = fs.readFileSync(new URL('../src/app/theme.css', import.meta.url), 'utf8');
const theme = fullTheme.slice(fullTheme.indexOf('/* ---- satark-arcade-reboot ---- */'));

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
  assert.equal(links.length, 5);
  assert.deepEqual(links.map(([, , label]) => label), ['Check', 'FIRSTLIGHT', 'Cases', 'Academy', 'Sensor']);
  assert.match(navigation, /toolDetailRoutes\.has\(pathname\)/);
  assert.match(navigation, /link\.href === '\/cases' && \(pathname === '\/cases' \|\| pathname === '\/reports'\)/);
});

test('the arcade background stays decorative, reduced-motion aware and out of the way', () => {
  const atmosphere = fs.readFileSync(new URL('../src/components/arcade-atmosphere.tsx', import.meta.url), 'utf8');
  assert.match(layout, /<ArcadeCabinetBack \/><ArcadeAtmosphere \/>/);
  assert.match(layout, /<ArcadeCabinetFront \/>/);
  assert.match(atmosphere, /prefers-reduced-motion: reduce/);
  assert.match(atmosphere, /document\.hidden/);
  assert.match(atmosphere, /powerPreference: 'low-power'/);
  assert.match(css, /\.arcade-atmosphere/);
  assert.match(css, /pointer-events:\s*none/);
});

test('no overlay intercepts navigation or pins notices over every page', () => {
  assert.doesNotMatch(layout, /RouteExperience|LocalModeNotice/);
  assert.equal(fs.existsSync(new URL('../src/app/route-experience.tsx', import.meta.url)), false);
});

test('the theme never loops text or panel decoration and keeps the pixel face for titles', () => {
  assert.doesNotMatch(theme, /infinite/);
  for (const selector of ['html body .nav-links a {', 'html body .btn, ', 'html body .pill, ', 'html body table th {']) {
    const start = theme.indexOf(selector);
    assert.ok(start >= 0, selector);
    const rule = theme.slice(start, theme.indexOf('}', start));
    assert.match(rule, /var\(--ax-body\)/, selector + ' uses the readable face');
  }
  assert.match(theme, /\.sentinel-hero h1 \{[^}]*var\(--ax-px\)/);
});

test('mobile navigation closes on Escape and restores focus to its toggle', () => {
  assert.match(navigation, /const mobileToggleRef = useRef<HTMLButtonElement>\(null\)/);
  assert.match(navigation, /event\.key === 'Escape'[\s\S]*?setMobileOpen\(false\)[\s\S]*?mobileToggleRef\.current\?\.focus\(\)/);
  assert.match(navigation, /ref=\{mobileToggleRef\}/);
});
