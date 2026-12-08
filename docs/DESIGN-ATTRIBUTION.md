# Design attribution

ffimzo's interface borrows structure and visual language from two sources. This
file records exactly what was borrowed, under what licence, and what was not.

## 1. Hermes Agent desktop application (MIT)

Source: the installed Hermes Agent desktop app (Nous Research), specifically its
`apps/desktop/DESIGN.md`, `src/styles.css`, `src/themes/presets.ts` and
`src/app/layout-constants.ts`. Captured reference:
`design/hermes-desktop/hermes-desktop-language.md`.

Borrowed:

* the **token architecture** — one seed colour, derived surfaces, text and stroke
  ladders, a single radius scalar, one shadow token, a named layer ladder;
* the **shell skeleton** — left rail, top bar, pane body, status bar, and its
  geometry constants;
* the **primitive inventory** — one button, badge, segmented control, bare switch,
  list row, loader, error state, empty state, log view;
* the **interaction rules** — focus owns the keyboard, one cancel gesture does one
  thing, cancellation is synchronous in the UI, the confirm-dialog contract,
  red reserved for real failures, motion follows state, no automatic focus steal,
  status rows with stop/dismiss, the status bar never hides dry-run/armed mode or
  the last outcome.

Not borrowed: any Hermes asset (brand mark, icon fonts, font files), the palette
itself, web-only effects (translucency, backdrop blur, particle fields, KaTeX),
the Electron shell, i18n catalogs, or any feature this project has not built.

Hermes Agent is MIT-licensed; this attribution is the notice required by that
licence for the design elements reused here.

## 2. Nous Research palette (nominative reference)

The brand core — electric blue ground `#0000f2`, paper `#f2f2f2`, accent
`#f2f200` — was measured from the public Nous Research website and recorded as
literal values in `crates/ffimzo-gui/src/theme.rs`, with the raw computed-style
dump kept as provenance in `design/nous/nous-tokens-raw.json`.

Colours are used here as a visual homage to the design language this project is
modelled on. No logo, wordmark or typeface from that site is copied, and no
endorsement is implied.

## 3. Fonts (SIL Open Font License 1.1)

Three **static** (non-variable) faces are embedded, each with its licence text
next to it under `crates/ffimzo-gui/assets/fonts/`, and all three licence texts
are reproduced in `dist/LICENCE-NOTICE.txt` and shown in the app's Settings pane:

| file | family | use |
|---|---|---|
| `Inter-Regular.ttf` | Inter | body / UI text |
| `BarlowCondensed-SemiBold.ttf` | Barlow Condensed | display / headings |
| `JetBrainsMono-Regular.ttf` | JetBrains Mono | code, hashes, keys |

OFL 1.1 permits embedding and redistribution with the licence text and without
selling the fonts on their own. The faces are unmodified upstream releases; their
SHA-256 pins live in `crates/ffimzo-gui/tests/theme_gate.rs` and in the WO33a
evidence.

## 4. What the interface does not copy

No proprietary Omziff layout, icon, string or colour is reproduced. The original
program's visual design is not a specification for this one; where a feature
exists in both, only the *behaviour* was reimplemented.
