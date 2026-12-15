# Accessibility: ADS-B SpoofWatch

SpoofWatch has two surfaces: the **CLI** and the **single-file HTML report**. Both must work without colour, without a mouse and with a screen reader. Where Jayson's `Design.md` sets visual rules (colours, type, spacing), follow it, as long as the targets below are still met.

## CLI

- **No colour-only meaning**: every severity is printed as a word and symbol (`HIGH ▲`, `MEDIUM ●`, `LOW ○`) as well as colour. Pass/fail in `evaluate` prints `PASS` / `FAIL`.
- **`--no-color` flag and `NO_COLOR` env var** both disable colour; colour is also off when stdout is not a TTY.
- **`--plain` / `--format text|json|jsonl`**: plain mode prints no box-drawing characters, no spinners, one finding per line (`0340A1 TELEPORT high score=92 implied_kt=4210 at 00:10:02`), which reads well in screen readers and logs.
- **No animation by default** when not a TTY; progress bars respect `--quiet`.
- **Readable output**: column headers in full words, units always shown (`kt`, `ft`, `NM`, `ft/min`), numbers right-aligned, times in ISO 8601 or `HH:MM:SS` from start.
- **Errors**: message says what was wrong, where (file and line), and how to fix it; exit codes documented (0 ok, 1 findings above `--fail-on`, 2 usage error, 3 input error).
- **Help text**: every command and option has `--help` with an example.

## HTML report (WCAG 2.2 AA)

- **Structure**: one `<h1>` (report title + input file), `<h2>` sections: Summary, Findings, Aircraft, Map, Method and limits. `<main>`, `<nav>` landmarks; skip link to Findings.
- **Findings first as a real table**: `<table>` with `<caption>`, `<th scope="col">`, sortable via buttons in headers that announce `aria-sort`. The map is supplementary; every fact on it is also in the table.
- **Map (SVG)**: `role="img"` with `aria-labelledby` pointing to a text summary ("25 aircraft, 6 flagged; flagged tracks shown dashed"). Flagged tracks use dashes and markers, not only red. Each track is focusable (`tabindex="0"`) with an accessible name (`0340A1, TELEPORT, high`) and shows details on focus and on hover.
- **Keyboard (2.1.1, 2.4.7, 2.4.11 Focus Not Obscured)**: all interactive elements reachable in logical order; visible focus ring ≥ 2 px with 3:1 contrast; no sticky header covering focus.
- **Contrast (1.4.3, 1.4.11)**: text ≥ 4.5:1, large text and UI components and graphics ≥ 3:1. Severity colours checked in light and dark (`prefers-color-scheme`).
- **Target size (2.5.8)**: buttons and sort controls at least 24×24 CSS px.
- **Reduced motion (2.3.3)**: track animation (stretch) disabled under `prefers-reduced-motion: reduce`; no autoplay.
- **Reflow and zoom (1.4.10, 1.4.4)**: usable at 320 CSS px wide and 200% zoom; the table scrolls horizontally inside a labelled region (`role="region"`, `aria-label`, `tabindex="0"`).
- **Language and title**: `<html lang="en">`, meaningful `<title>`.
- **Status**: summary counts in a `<dl>`; no live regions needed (static page).

## How to test

- **Automated**: in CI, run `axe-core` via `npx @axe-core/cli docs/sample/report.html --exit` (or Playwright + `@axe-core/playwright`); zero serious or critical violations.
- **HTML validity**: `npx html-validate docs/sample/report.html`.
- **Contrast**: check severity palette with a contrast checker; add a unit test that computes contrast ratios of the palette constants.
- **Keyboard**: tab through the report: skip link, sort buttons, each map track; focus always visible.
- **Screen reader**: NVDA + Firefox on Windows, or Orca on Linux, or VoiceOver on macOS: read the Summary, navigate the Findings table by cells, confirm the map's text alternative.
- **CLI**: run every command with `NO_COLOR=1` and with `| cat`; confirm no ANSI codes (`grep -P '\x1b\['` finds nothing) and that meaning survives. Snapshot tests for `--plain` output.
- **Zoom**: 200% and 400% in the browser, 320 px viewport in devtools.
