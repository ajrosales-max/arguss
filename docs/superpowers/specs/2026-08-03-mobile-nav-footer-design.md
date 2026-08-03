# Mobile Nav & Footer Design

**Date:** 2026-08-03
**Status:** Approved for planning
**Scope:** Top navigation and site footer responsive behavior only

## Problem

The site has a viewport meta tag, but the shared chrome is desktop-only:

- `_nav.html` uses a horizontal flex row (logo + long tagline + all links + Scan dropdown) with no hamburger, no breakpoints, and no mobile panel.
- `_footer.html` uses a fixed 4-column grid (`2fr 1fr 1fr 1fr`) with no stacking rules.
- Nav/footer layout is mostly inline styles; shared link styles live in `base.css`.

On narrow viewports, links overflow or crowd, and the footer becomes an unreadable multi-column squeeze.

## Goals

1. Mobile-usable top navigation via hamburger → slide-down full-width panel.
2. Mobile-usable footer: brand full-width, then link columns in a 2-column grid.
3. Hide the long logo tagline below the breakpoint.
4. Preserve current desktop nav and footer appearance at ≥769px.
5. Meet basic accessibility: focusable toggle, `aria-expanded` / `aria-controls`, Escape to close, no focus trap required for v1.

## Non-goals

- Making page body content (home, results, wizard, etc.) fully mobile-ready.
- Redesigning visual brand, colors, or typography.
- Adding new nav destinations or footer columns.
- Introducing new JS frameworks or CSS libraries.

## Decisions (confirmed)

| Topic | Choice |
|-------|--------|
| Mobile nav pattern | Hamburger → full-width slide-down panel under sticky bar; Scan expands inline |
| Mobile footer | Brand full width on top; Product / Project / Data sources in 2-column grid |
| Tagline | Hide below ~768px; logo only in the bar |
| Implementation approach | CSS-first in `base.css` + small JS toggle (Approach 1) |

## Breakpoint

- **Mobile:** `max-width: 768px`
- **Desktop:** `min-width: 769px` (existing horizontal nav + Scan dropdown unchanged)

## Architecture

### Components

1. **Sticky nav bar** (existing `.arguss-nav`)
   - Left: logo (full variant)
   - Tagline: visible desktop only (`.nav-tagline` or equivalent)
   - Right desktop: existing link row + Scan dropdown
   - Right mobile: hamburger button only

2. **Mobile panel** (new)
   - Sibling under the bar inner flex row, full width of the nav
   - Same dark surface as nav
   - Vertical list of primary links
   - Scan as expandable subsection (Scan URL, Upload File) — not a floating desktop-style dropdown
   - Closed by default; open when hamburger toggled

3. **Footer** (existing structure, responsive CSS)
   - Brand column spans full width on mobile
   - Three link columns use `grid-template-columns: 1fr 1fr` (third wraps)
   - Bottom copyright row remains readable (flex wrap if needed)

### Data flow / state

- Single boolean: mobile menu open/closed (class on nav or `aria-expanded` on toggle).
- Scan subsection open/closed independent of panel (or auto-collapsed when panel closes — either is fine; prefer collapse on panel close for simplicity).
- Body scroll lock while mobile panel is open.
- Closing triggers: hamburger toggle, Escape, click outside panel/toggle.

### Files

| File | Change |
|------|--------|
| `arguss/web/templates/partials/_nav.html` | Semantic classes, hamburger, mobile panel markup, toggle JS |
| `arguss/web/templates/partials/_footer.html` | Replace inline grid with classes; keep link content |
| `arguss/web/static/css/base.css` | Nav/footer layout classes + `@media (max-width: 768px)` rules |

Optional later (not required for v1): extract nav JS to `/static/js/nav.js` if the inline script grows.

## Interaction details

### Hamburger

- Visible only ≤768px.
- `aria-label` toggles between “Open menu” / “Close menu” (or equivalent).
- `aria-expanded="true|false"`, `aria-controls` pointing at panel id.
- Icon: simple CSS or inline SVG bars → X when open.

### Mobile panel

- Slides/expands down from under the sticky bar (CSS transition; respect `prefers-reduced-motion`).
- Links are large enough for touch (≥44px tap target preferred).
- Scan: button or disclosure that reveals Scan URL + Upload File inline.

### Desktop (≥769px)

- Hide hamburger and mobile panel entirely (`display: none` or equivalent).
- Keep existing Scan dropdown behavior and script.

## Error / edge cases

- Resize from mobile (open) to desktop: close panel, unlock scroll, reset aria state.
- Keyboard: Escape closes panel; Tab order follows DOM (toggle → panel links when open).
- No auth/user chrome in nav today — empty right-side demo slot can stay as-is or be omitted from mobile panel.

## Testing

Manual checks at ~375px and ~768px widths:

- [ ] Tagline hidden; logo + hamburger visible
- [ ] Panel opens/closes; body does not scroll behind open panel
- [ ] All primary links navigate correctly
- [ ] Scan expands to Scan URL / Upload File
- [ ] Escape and outside click close the panel
- [ ] Footer: brand on top, 2-column link grid, copyright readable
- [ ] Desktop (≥769px) unchanged: horizontal links + Scan dropdown
- [ ] `prefers-reduced-motion`: panel appears without motion

## Success criteria

- On a phone-width viewport, every nav and footer destination is reachable without horizontal overflow.
- Desktop chrome looks and behaves as it does today.
- No new dependencies.
