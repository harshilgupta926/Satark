// Phone-width audit: horizontal overflow and visible controls outside the 375 px viewport, per route.
import { chromium } from 'playwright';
const base = process.env.SATARK_WEB_URL || 'http://localhost:3700';
const routes = process.argv.slice(2);
const browser = await chromium.launch(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH } : {});
const page = await browser.newPage({ viewport: { width: 375, height: 812 }, isMobile: true, hasTouch: true });
for (const r of routes) {
  const res = await page.goto(base + r, { waitUntil: 'networkidle' }).catch(e => null);
  await page.waitForTimeout(800);
  const info = await page.evaluate(() => {
    const over = document.documentElement.scrollWidth - window.innerWidth;
    const off = [...document.querySelectorAll('button, a, input, select, textarea, [role=tab]')].filter(el => {
      const b = el.getBoundingClientRect(); const cs = getComputedStyle(el);
      return b.width > 0 && b.height > 0 && cs.visibility !== 'hidden' && cs.display !== 'none' && (b.right > innerWidth + 1 || b.left < -1);
    }).slice(0, 5).map(el => ((el.innerText || el.getAttribute('aria-label') || el.tagName).trim().slice(0, 35)) + '@' + Math.round(el.getBoundingClientRect().left) + '-' + Math.round(el.getBoundingClientRect().right));
    const small = [...document.querySelectorAll('button, a, input, select')].filter(el => { const b = el.getBoundingClientRect(); return b.width > 0 && b.height > 0 && b.height < 24 && getComputedStyle(el).visibility !== 'hidden'; }).length;
    return { over, off, small };
  });
  console.log(`${r} [${res?.status()}] overflow=${info.over} offscreen=${JSON.stringify(info.off)} tiny-targets=${info.small}`);
}
await browser.close();
