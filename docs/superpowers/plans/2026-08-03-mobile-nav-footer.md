# Mobile Nav & Footer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the shared top nav and footer usable on phone-width viewports without changing desktop appearance.

**Architecture:** Move nav/footer layout from inline styles into `base.css` classes. At `max-width: 768px`, hide the desktop link row and tagline, show a hamburger that toggles a full-width slide-down panel (Scan expands inline). Footer becomes brand full-width + 2-column link grid. Small inline JS in `_nav.html` handles open/close, Escape, outside click, scroll lock, and resize cleanup.

**Tech Stack:** Jinja2 HTML partials, CSS design tokens (`tokens.css` / `base.css`), vanilla JS (no new deps), pytest + FastAPI TestClient for markup assertions.

## Global Constraints

- Breakpoint: mobile `max-width: 768px`; desktop `min-width: 769px`.
- Hide logo tagline on mobile; logo only in the bar.
- Mobile nav: hamburger → full-width slide-down panel; Scan expands inline.
- Mobile footer: brand full width on top; Product / Project / Data sources in 2-column grid.
- Preserve current desktop nav + Scan dropdown behavior.
- No new JS/CSS libraries; no page-body mobile work in this plan.
- Collapse mobile Scan subsection when the panel closes.
- Respect `prefers-reduced-motion` for panel open/close animation.
- Keep existing footer link copy and destinations (including white paper / GitHub / data sources).

---

## File Structure

| File | Responsibility |
|------|----------------|
| `arguss/web/templates/partials/_nav.html` | Nav markup (bar, hamburger, desktop links, mobile panel) + dropdown/mobile JS |
| `arguss/web/templates/partials/_footer.html` | Footer markup with semantic layout classes |
| `arguss/web/static/css/base.css` | Nav/footer layout, panel, hamburger, responsive rules (extend existing nav/footer section ~lines 84–196) |
| `tests/test_dashboard_routes.py` | Markup assertions for hamburger, panel, footer classes |

No new static JS file for v1 (script stays in `_nav.html`).

---

### Task 1: Footer responsive layout

**Files:**
- Modify: `arguss/web/templates/partials/_footer.html`
- Modify: `arguss/web/static/css/base.css` (after `.footer-link` rules)
- Test: `tests/test_dashboard_routes.py`

**Interfaces:**
- Consumes: existing `.footer-link` styles; design tokens
- Produces: `.arguss-footer`, `.arguss-footer__inner`, `.arguss-footer__grid`, `.arguss-footer__brand`, `.arguss-footer__col`, `.arguss-footer__heading`, `.arguss-footer__list`, `.arguss-footer__bottom`, `.arguss-footer__tagline`

- [ ] **Step 1: Write the failing markup test**

Add near `test_footer_shows_two_entry_points_only` in `tests/test_dashboard_routes.py`:

```python
def test_footer_has_responsive_layout_classes(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == status.HTTP_200_OK
    text = response.text
    assert 'class="arguss-footer"' in text
    assert "arguss-footer__grid" in text
    assert "arguss-footer__brand" in text
    assert 'href="/scan" class="footer-link">Scan</a>' in text
    assert 'href="/upload" class="footer-link">Upload</a>' in text
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_dashboard_routes.py::test_footer_has_responsive_layout_classes -v`

Expected: FAIL — `arguss-footer` not in response.

- [ ] **Step 3: Replace footer markup with classes**

Rewrite `_footer.html`:

```html
<footer class="arguss-footer">
  <div class="arguss-footer__inner">
    <div class="arguss-footer__grid">
      <div class="arguss-footer__brand">
        {% with logo_variant="full", logo_size=32 %}
          {% include "partials/_logo.html" %}
        {% endwith %}
        <p class="arguss-footer__tagline">
          Autonomous npm supply chain remediation that knows when not to merge.
        </p>
      </div>
      <div class="arguss-footer__col">
        <h4 class="arguss-footer__heading">Product</h4>
        <ul class="arguss-footer__list">
          <li><a href="/scan" class="footer-link">Scan</a></li>
          <li><a href="/upload" class="footer-link">Upload</a></li>
        </ul>
      </div>
      <div class="arguss-footer__col">
        <h4 class="arguss-footer__heading">Project</h4>
        <ul class="arguss-footer__list">
          <li><a href="/how-it-works" class="footer-link">How It Works</a></li>
          <li><a href="/about" class="footer-link">About</a></li>
          <li><a href="/static/docs/Arguss-White-Paper.pdf" class="footer-link" target="_blank" rel="noopener noreferrer">White Paper</a></li>
          <li><a href="https://github.com/ajrosales-max/arguss" class="footer-link" target="_blank" rel="noopener noreferrer">GitHub →</a></li>
        </ul>
      </div>
      <div class="arguss-footer__col">
        <h4 class="arguss-footer__heading">Data sources</h4>
        <ul class="arguss-footer__list">
          <li><a href="https://osv.dev" class="footer-link" target="_blank" rel="noopener noreferrer">OSV.dev</a></li>
          <li><a href="https://www.first.org/epss/" class="footer-link" target="_blank" rel="noopener noreferrer">FIRST.org EPSS</a></li>
          <li><a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" class="footer-link" target="_blank" rel="noopener noreferrer">CISA KEV</a></li>
        </ul>
      </div>
    </div>
    <div class="arguss-footer__bottom">
      <span>Built by Arguss</span>
      <span>© 2026 Arguss</span>
    </div>
  </div>
</footer>
```

Do not change link URLs or visible copy.

- [ ] **Step 4: Add footer CSS to `base.css`**

Insert after `.footer-link:hover::after`:

```css
.arguss-footer {
  background: var(--color-surface-dark);
  color: var(--color-text-on-dark-muted);
  padding: var(--space-10) var(--space-6) var(--space-6);
  margin-top: 0;
}
.arguss-footer__inner { max-width: 1280px; margin: 0 auto; }
.arguss-footer__grid {
  display: grid;
  grid-template-columns: 2fr 1fr 1fr 1fr;
  gap: var(--space-8);
  margin-bottom: var(--space-8);
}
.arguss-footer__tagline {
  margin-top: var(--space-4);
  max-width: 320px;
  line-height: var(--leading-relaxed);
}
.arguss-footer__heading {
  color: var(--color-text-on-dark);
  font-weight: var(--weight-medium);
  font-size: var(--text-sm);
  margin: 0 0 var(--space-4);
}
.arguss-footer__list {
  list-style: none; padding: 0; margin: 0;
  display: flex; flex-direction: column; gap: var(--space-3);
}
.arguss-footer__bottom {
  border-top: 1px solid rgba(255, 255, 255, 0.08);
  padding-top: var(--space-5);
  font-size: var(--text-xs);
  display: flex; justify-content: space-between; align-items: center;
  flex-wrap: wrap; gap: var(--space-2);
}
@media (max-width: 768px) {
  .arguss-footer { padding: var(--space-8) var(--space-4) var(--space-5); }
  .arguss-footer__grid { grid-template-columns: 1fr 1fr; gap: var(--space-6); }
  .arguss-footer__brand { grid-column: 1 / -1; }
}
```

- [ ] **Step 5: Run footer tests**

```bash
pytest tests/test_dashboard_routes.py::test_footer_has_responsive_layout_classes \
  tests/test_dashboard_routes.py::test_footer_shows_two_entry_points_only -v
```

Expected: both PASS.

- [ ] **Step 6: Commit**

```bash
git add arguss/web/templates/partials/_footer.html arguss/web/static/css/base.css tests/test_dashboard_routes.py
git commit -m "Make footer responsive with brand-first mobile grid."
```

---

### Task 2: Nav markup — hamburger + mobile panel + CSS

**Files:**
- Modify: `arguss/web/templates/partials/_nav.html`
- Modify: `arguss/web/static/css/base.css`
- Test: `tests/test_dashboard_routes.py`

**Interfaces:**
- Consumes: `.nav-link`, `.nav-dropdown*`, tokens
- Produces: `.arguss-nav`, `.arguss-nav__inner`, `.arguss-nav__brand`, `.nav-tagline`, `.arguss-nav__desktop`, `.arguss-nav__toggle`, `.arguss-nav__toggle-bars`, `.arguss-nav__panel`, `.arguss-nav__panel-link`, `.arguss-nav__panel-scan`, `.arguss-nav__panel-scan-toggle`, `.arguss-nav__panel-scan-items`, `.arguss-nav.is-open`, `body.nav-open`, `#arguss-nav-toggle`, `#arguss-nav-panel`, `#arguss-nav-panel-scan-items`

- [ ] **Step 1: Write the failing nav markup test**

```python
def test_nav_has_mobile_menu_controls(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == status.HTTP_200_OK
    text = response.text
    assert 'id="arguss-nav-toggle"' in text
    assert 'id="arguss-nav-panel"' in text
    assert 'aria-controls="arguss-nav-panel"' in text
    assert "nav-tagline" in text
    assert "arguss-nav__desktop" in text
    assert "arguss-nav__panel-link" in text
    assert 'href="/why-arguss"' in text
    assert 'href="/top-packages"' in text
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_dashboard_routes.py::test_nav_has_mobile_menu_controls -v`
Expected: FAIL — `arguss-nav-toggle` missing.

- [ ] **Step 3: Rewrite `_nav.html` structure**

Replace `_nav.html` with:
- `.arguss-nav` > `.arguss-nav__inner` containing brand+`.nav-tagline`, `.arguss-nav__desktop` (existing links + Scan dropdown), `#arguss-nav-toggle` hamburger
- `#arguss-nav-panel` sibling with panel links + Scan disclosure (`#arguss-nav-panel-scan-items`)
- Mirror exact destinations from current nav
- Keep desktop dropdown script until Task 3

Full HTML for the panel/toggle IDs must match Interfaces above (`aria-controls="arguss-nav-panel"`, `aria-label="Open menu"`).

- [ ] **Step 4: Add nav layout + mobile CSS after `.nav-dropdown-item:hover`**

Include: sticky `.arguss-nav`, flex inner, hide `.nav-tagline` + `.arguss-nav__desktop` at max-width 768px, show 44px `.arguss-nav__toggle`, bars→X when `.is-open`, panel `display:flex` when `.arguss-nav.is-open .arguss-nav__panel:not([hidden])`, hide toggle+panel at min-width 769px with `display:none !important`, `body.nav-open { overflow:hidden }`, `prefers-reduced-motion` disables bar transitions, panel links min-height 44px.

JS contract: open clears `panel.hidden` + adds `.is-open`; close sets `hidden` + removes `.is-open`.

- [ ] **Step 5: Run nav + home tests**

```bash
pytest tests/test_dashboard_routes.py::test_nav_has_mobile_menu_controls \
  tests/test_dashboard_routes.py::test_home_page_renders_with_nav_and_footer -v
```
Expected: both PASS.

- [ ] **Step 6: Commit**

```bash
git add arguss/web/templates/partials/_nav.html arguss/web/static/css/base.css tests/test_dashboard_routes.py
git commit -m "Add mobile nav markup and responsive chrome styles."
```

---

### Task 3: Mobile nav JavaScript (toggle, a11y, edge cases)

**Files:**
- Modify: `arguss/web/templates/partials/_nav.html` (replace `<script>` block)
- Test: manual checklist; keep pytest markup tests green

**Interfaces:**
- Consumes: `#arguss-nav-toggle`, `#arguss-nav-panel`, `.arguss-nav`, `.arguss-nav__panel-scan`, `.arguss-nav__panel-scan-toggle`, `#arguss-nav-panel-scan-items`, `.nav-dropdown`
- Produces: `.arguss-nav.is-open`, `body.nav-open`, aria updates, Scan collapse on panel close

- [ ] **Step 1: Replace nav `<script>` with `setupArgussNav()`**

Implement one IIFE that:
1. Preserves desktop Scan dropdown (toggle click, outside click, Escape)
2. Mobile toggle: open/close `#arguss-nav-panel` — set/clear `.is-open`, `panel.hidden`, `aria-expanded`, `aria-label` ("Open menu"/"Close menu"), `body.nav-open`
3. Scan subsection toggle; call `closeScan()` from `closeMobile()`
4. Escape closes desktop + mobile
5. Outside click: close desktop if outside `.nav-dropdown`; close mobile if outside `.arguss-nav`
6. `matchMedia('(min-width: 769px)')` change → `closeMobile()`

- [ ] **Step 2: Re-run markup regression tests**

```bash
pytest tests/test_dashboard_routes.py::test_nav_has_mobile_menu_controls \
  tests/test_dashboard_routes.py::test_home_page_renders_with_nav_and_footer \
  tests/test_dashboard_routes.py::test_footer_has_responsive_layout_classes \
  tests/test_dashboard_routes.py::test_footer_shows_two_entry_points_only -v
```
Expected: all PASS.

- [ ] **Step 3: Manual verification**

At ~375px and ~768px: tagline hidden; hamburger works; body scroll locked when open; panel links work; Scan expands/collapses; Escape + outside click close; footer brand + 2-col grid; ≥769px desktop unchanged.

- [ ] **Step 4: Commit**

```bash
git add arguss/web/templates/partials/_nav.html
git commit -m "Wire mobile nav toggle, a11y, and breakpoint cleanup."
```

---

## Spec coverage (self-review)

| Spec requirement | Task |
|------------------|------|
| Hamburger → slide-down panel | 2 + 3 |
| Scan expands inline | 2 + 3 |
| Hide tagline on mobile | 2 |
| Footer brand + 2-col grid | 1 |
| Desktop unchanged ≥769px | 2 + 3 |
| Escape / outside / scroll lock | 3 |
| Collapse Scan on panel close | 3 |
| prefers-reduced-motion | 2 |
| Markup tests | 1–2 |

Canonical names: `#arguss-nav-toggle`, `#arguss-nav-panel`, `.arguss-nav.is-open`, `body.nav-open`, `.arguss-footer__*`, breakpoint 768/769.
