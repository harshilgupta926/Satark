# SATARK UI design notes

SATARK is an evidence-first security workspace. Visual polish must reduce
cognitive load, make the next action obvious, and never overstate what a local
heuristic, model hint, or provider integration can establish.

## Information architecture

- **Overview:** explain the product in plain language, provide a clear first
  action, surface the main workflows, and keep the complete capability map
  behind a disclosure rather than showing every tool at once.
- **Protect:** quick analysis of messages, URLs and selected files. Keep input,
  processing state, result, evidence and next steps in a predictable order.
- **Command / FIRSTLIGHT:** case-based incident work. Organize evidence,
  integrity checks, findings, timeline, investigation, reports and guarded
  response into comprehensible work areas. Do not hide important integrity or
  safety boundaries behind decorative tabs.
- **Academy:** separate learning and practice from operational investigations.
- **Sensor:** explain the local endpoint collector, supported inputs and
  limitations before presenting operator commands.
- **Account and workspace setup:** explain browser-only versus hosted mode
  before asking users to configure a tenant or sign in.

The primary navigation stays compact. Detail routes remain directly reachable
from the relevant workspace and capability cards; reducing top-level links
must not remove product functionality.

## Visual system

- Use a midnight-purple base with pink and violet as primary interaction
  accents, cyan as a supporting highlight, and distinct semantic colors for
  verified, caution and danger states.
- Keep body copy and dense evidence data highly readable. Display fonts are
  reserved for short labels and brand moments.
- Use bounded content widths, consistent spacing, clear surface hierarchy and
  restrained glow. Do not decorate every card equally.
- Capability descriptions must state what the tool actually does and what it
  cannot prove.
- Avoid duplicated navigation, repeated capability directories, redundant
  explanatory panels and controls that do not lead to a real action.
- Never imply that a provider is connected, an analysis is complete, a threat
  feed is live or a response action has run unless the underlying state proves
  it.

## Motion and accessibility

- Honor `prefers-reduced-motion: reduce` across CSS and JavaScript effects.
- Keep keyboard focus visible and restore focus when transient navigation
  closes. Escape should dismiss modal or menu surfaces where appropriate.
- Provide a skip link, semantic landmarks, ordered headings and descriptive
  accessible names for controls.
- Do not communicate risk through color alone.
- Use animation to explain state changes, not as ambient distraction.
- Decorative canvas and visual layers must not intercept pointer or keyboard
  input and must be hidden from assistive technology.

## Performance and verification

- Bundle fonts and runtime assets locally; do not add third-party CDNs to the
  critical path.
- Expensive analysis runs only after explicit user action and must expose
  loading, success, empty and failure states.
- Keep media processing bounded by file size, dimensions, duration and worker
  limits. Release object URLs and temporary resources when the user changes
  input or leaves the page.
- Run the web type-check, unit/contract tests, production build, browser smoke
  suite and browser-only end-to-end journey.
- Browser coverage should include desktop, tablet, mobile and narrow mobile
  widths, keyboard navigation, focus restoration and reduced-motion behavior.
- Automated checks do not replace a manual visual review on real devices or
  live-provider acceptance for deployments that claim hosted integrations.
