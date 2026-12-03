# Arcade theme

SATARK's Next.js workspace uses a restrained synthwave / arcade visual system:
midnight-purple surfaces, pink and violet interaction accents, cyan supporting
signals, and security-state colors that remain semantically distinct. The theme
is presentation-only; it must not imply a scan, provider connection, threat
feed, score, or response action that has not actually occurred.

## Where it lives

| File | Role |
| --- | --- |
| `web/src/app/design-system.css` | Shared design tokens and reusable component foundations. |
| `web/src/app/arcade-refresh.css` | Shared console refinements and layout treatment. |
| `web/src/app/satark-redesign.css` | SATARK-specific visual layer, responsive states and arcade palette overrides. |
| `web/src/components/arcade-atmosphere.tsx` | Decorative WebGL atmosphere with low-power and reduced-motion handling. |
| `web/src/app/layout.tsx` | Imports local fonts and global styles; mounts the decorative atmosphere. |

The obsolete, unreferenced `web/src/app/arcade.css` stylesheet was removed.
Do not reintroduce it as a second competing theme layer.

## Typography and visual ingredients

| Ingredient | License | How it is used |
| --- | --- | --- |
| Geist | SIL OFL 1.1 | Primary readable interface and body typography. |
| Press Start 2P | SIL OFL 1.1 | Sparse display/brand moments only. |
| VT323 | SIL OFL 1.1 | Short arcade labels and supporting display text. |
| Synthwave gradients, borders and glow | Project-authored CSS | Visual framing, never a substitute for status text. |

Fonts are bundled and served from the app's own origin. No third-party font
CDN is required at runtime.

## Guard rails

- **Readable body copy.** Paragraphs, tables, evidence and code use Geist /
  Geist Mono. Pixel fonts are reserved for short display moments.
- **Accessible state.** Risk and integrity states use text labels as well as
  color. Focus indicators must remain visible.
- **Motion is optional.** The WebGL atmosphere pauses when the tab is hidden,
  uses a low-power context, and respects `prefers-reduced-motion`.
- **Decorative layers do not intercept input.** The atmosphere canvas is
  `pointer-events: none` and hidden from assistive technology.
- **No pretend controls.** Scores, progress, provider status and response
  controls must reflect real state.
- **Responsive layouts.** Browser smoke coverage targets desktop, tablet,
  mobile and narrow mobile widths. A production visual review remains a
  separate acceptance step.
- **No horizontal overflow.** Route-level browser checks guard against
  viewport overflow; manual device QA is still required before release.


## OSDHack-inspired motion and screen finish

The shared web shell adds an original, low-intensity CRT phosphor texture, slow sync beam, moving hero glint, lit navigation edge, tactile control feedback and selectable module hover states. These effects are decorative, pointer-transparent, reduced-motion aware and toned down on small screens. The OSDHack 2026 repository is used as visual inspiration for its CRT scanlines, atmospheric grid, attract-mode motion and responsive arcade treatment; no code, assets or game UI are copied. The product keeps standard semantic navigation, readable text, accessible focus and evidence-first workflows rather than adopting a game menu.
