/**
 * Decorative arcade cabinet layers. Purely visual: a synthwave grid floor with rising
 * pixel embers behind the page, and a CRT glass layer (scanlines, vignette, bezel) in front.
 * Both are aria-hidden, ignore pointer input and are static under prefers-reduced-motion.
 */
const EMBERS = Array.from({ length: 14 }, (_, i) => ({
  left: (i * 37 + 11) % 100,
  size: 3 + (i % 3) * 2,
  delay: (i * 1.7) % 12,
  duration: 11 + (i % 5) * 2.5,
  tone: ['pink', 'cyan', 'amber', 'violet'][i % 4],
}));

export function ArcadeCabinetBack() {
  return (
    <div className="cab-back" aria-hidden="true">
      <i className="cab-floor" />
      {EMBERS.map((e, i) => (
        <i key={i} className={'cab-ember cab-ember-' + e.tone}
          style={{ left: e.left + '%', width: e.size, height: e.size, animationDelay: e.delay + 's', animationDuration: e.duration + 's' }} />
      ))}
    </div>
  );
}

export function ArcadeCabinetFront() {
  return (
    <div className="cab-front" aria-hidden="true">
      <i className="cab-scan" />
      <i className="cab-vignette" />
      <i className="cab-bezel" />
    </div>
  );
}
