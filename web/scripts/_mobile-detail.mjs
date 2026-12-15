import { chromium } from 'playwright';
const base = process.env.SATARK_WEB_URL || 'http://localhost:3700';
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 375, height: 812 }, isMobile: true, hasTouch: true });
for (const r of process.argv.slice(2)) {
  await page.goto(base + r, { waitUntil: 'networkidle' });
  await page.waitForTimeout(800);
  console.log('##', r, JSON.stringify(await page.evaluate(() => {
    const desc = el => { const p = []; let e = el; for (let i = 0; i < 4 && e; i++, e = e.parentElement) p.push(e.tagName.toLowerCase() + (e.id ? '#' + e.id : '') + (e.className && typeof e.className === 'string' ? '.' + e.className.trim().split(/\s+/).slice(0, 2).join('.') : '')); return p.join(' < '); };
    const off = [...document.querySelectorAll('button, a, input, select, textarea')].filter(el => { const b = el.getBoundingClientRect(); return b.width > 0 && (b.right > innerWidth + 1); }).map(el => ({ el: desc(el), w: Math.round(el.getBoundingClientRect().width), text: (el.innerText || el.type || '').slice(0, 40) }));
    const tiny = [...document.querySelectorAll('button, a, input, select')].filter(el => { const b = el.getBoundingClientRect(); return b.width > 0 && b.height > 0 && b.height < 24; }).map(el => ({ el: desc(el), h: Math.round(el.getBoundingClientRect().height), text: (el.innerText || '').slice(0, 30) }));
    return { off, tiny };
  }), null, 1));
}
await browser.close();
