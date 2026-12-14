'use client';

import { useEffect, useRef } from 'react';

// Pixel horizon behind every page: far mountains, a near city and a floor grid.
// Each layer moves at its own speed as the page scrolls, so the content reads as
// standing in front of a world rather than on a flat sheet. Decorative only.

// Stepped silhouettes, one point per 8px column, so edges stay pixel-crisp.
function stepped(heights: number[], step: number, height: number) {
  let d = `M0 ${height}`;
  heights.forEach((h, i) => { d += ` V${height - h} H${(i + 1) * step}`; });
  return d + ` V${height} Z`;
}

const MOUNTAINS = [18, 26, 34, 44, 52, 60, 66, 60, 54, 46, 40, 48, 58, 70, 82, 90, 84, 74, 62, 54, 46, 38, 44, 52, 62, 72, 78, 70, 58, 46,
  36, 28, 34, 42, 50, 58, 64, 72, 80, 88, 94, 86, 76, 64, 52, 42, 34, 26, 32, 40, 50, 60, 68, 60, 50, 40, 32, 24, 20, 28];
const CITY = [22, 22, 40, 40, 40, 30, 30, 58, 58, 58, 58, 26, 26, 34, 34, 72, 72, 72, 44, 44, 30, 30, 30, 52, 52, 64, 64, 64, 64, 28,
  28, 38, 38, 38, 86, 86, 86, 48, 48, 26, 26, 56, 56, 56, 34, 34, 34, 62, 62, 40, 40, 24, 24, 46, 46, 46, 70, 70, 32, 32];

// Lit windows: [column, row] pairs inside the city blocks, chosen once so the skyline never flickers.
const WINDOWS: Array<[number, number, string]> = [
  [8, 50, '#19e6ff'], [9, 42, '#ff3d9a'], [16, 64, '#ffd23f'], [17, 56, '#19e6ff'], [17, 40, '#19e6ff'], [24, 44, '#ff3d9a'],
  [26, 56, '#19e6ff'], [27, 40, '#ffd23f'], [35, 78, '#ff3d9a'], [35, 62, '#19e6ff'], [36, 46, '#19e6ff'], [42, 48, '#ffd23f'],
  [48, 54, '#19e6ff'], [54, 38, '#ff3d9a'], [56, 62, '#19e6ff'], [57, 24, '#ffd23f'],
];

export default function ArcadeParallax() {
  const root = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const el = root.current;
    if (!el) return;
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)');
    let frame = 0;
    const update = () => {
      frame = 0;
      const max = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
      // 0 at the top of the page, 1 at the bottom; layers rise by different amounts.
      el.style.setProperty('--scroll', reduce.matches ? '0' : String(Math.min(1, window.scrollY / max)));
    };
    const onScroll = () => { if (!frame) frame = requestAnimationFrame(update); };
    update();
    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('resize', onScroll);
    reduce.addEventListener('change', update);
    return () => {
      window.removeEventListener('scroll', onScroll);
      window.removeEventListener('resize', onScroll);
      reduce.removeEventListener('change', update);
      if (frame) cancelAnimationFrame(frame);
    };
  }, []);

  const w = MOUNTAINS.length * 8;
  return (
    <div className="arcade-parallax" ref={root} aria-hidden="true">
      <svg className="px-layer px-far" viewBox={`0 0 ${w} 100`} preserveAspectRatio="none" shapeRendering="crispEdges">
        <path d={stepped(MOUNTAINS, 8, 100)} />
      </svg>
      <svg className="px-layer px-near" viewBox={`0 0 ${w} 100`} preserveAspectRatio="none" shapeRendering="crispEdges">
        <path d={stepped(CITY, 8, 100)} />
        {WINDOWS.map(([col, row, fill]) => <rect key={`${col}-${row}`} x={col * 8 + 2} y={100 - row + 4} width="3" height="3" fill={fill} />)}
      </svg>
      <div className="px-layer px-floor" />
    </div>
  );
}
