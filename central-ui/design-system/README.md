# Admin console design system

The rules, tokens, patterns and components of the admin console (`central-ui/src`). Read this
before changing a console screen; `.claude/rules/frontend.md` makes it mandatory. The login forms
(`central-ui/forms`) are a separate stack with their own themes and rules.

Files next to this one:

- `specimen.html`: a static page that shows every token and the main patterns in both themes.
  Open it in a browser (no server needed); the switch in its sidebar footer flips the page theme.
  Its token block is a copy of `index.html`'s; keep it in step.
- `contrast.mjs`: the WCAG check over the tokens in `index.html`. `npm run design:contrast`
  fails when a required pair is below its threshold; `-- --md` prints the full table.

## Principles

1. **Two materials, one layout.** Dark is the website's space: a warm near-black page, veins of light
   in the corner, obsidian cards with a lit upper rim, a planet's limb under a short page. Light is the
   ship's interior: brushed steel, porcelain cards, metal seams where the page is empty. Copper is the
   accent in both (links, focus, the lamp of the current item); the primary button is graphite in light
   and ivory in dark. Text is Wix Madefor Text, the site's face, with JetBrains Mono for code. The
   layout never depends on the theme. **Material goes on things that are material** (the page, the
   sidebar, a card, its header band, a button); text, chips, fields and states stay flat, and nothing
   decorative ever crosses or touches text: the backdrop lives only where no content is laid out.
2. **Tokens, never literals.** Every colour is a custom property defined once per theme in
   `index.html`; every corner is a `--radius-*` token, every shadow a `--shadow-*` token. A
   component never writes a hex, `rgb()` or `white`. A new colour is a new token with a value in
   both themes, a line in the table below, and a green `design:contrast`.
3. **View first.** A record opens read-only (title, meta, one card per group with its own Edit,
   a Fixed card, the danger card last): on a page for a large entity, in the side panel next to
   its table for a small one. A list never edits; it opens.
4. **One primary action per page.** The page header carries it; cards carry secondary buttons.
5. **Same words everywhere.** A setting looks the same where it is chosen (wizard), where it is
   read (record card) and where it is changed (group editor).
6. **Quiet by default.** Neutral surfaces, colour only for the accent, states and danger. Labels and
   table headers are in sentence case at a normal weight; capitals are for the sidebar's and the rail's
   group labels only. Hover
   changes a border or a text colour, not the layout. No meaningless counters: a number that names
   nothing (`3 permissions`, `(2 selected)`, `GROUP · 4`) gives way to the values themselves (up to
   two chips and `+N`); meta chips in a panel header carry status only (`Inactive`, `Missing: ru`).
   Filter pills carry no counts either (`All`, `Active`).
7. **Accessible by construction.** Text 4.5:1, controls and focus 3:1, targets 24px, visible focus,
   native elements, labels on everything, motion off under `prefers-reduced-motion`.

## Tokens

Defined in `index.html` under `:root[data-theme='light']` (also the bare `:root`) and
`:root[data-theme='dark']`. They inherit into every shadow root, so `src/styles/theme.ts` defines
only the non-colour tokens (fonts, spacing, radius, transitions).

Semantic sets follow one rule: `X` is the colour on a surface (text, icon, outline, solid fill for
danger), `X-subtle` is a fill (badge, banner, selected row), `X-text` is the text on `X-subtle`,
`X-border` is the outline of something filled with `X-subtle`.

| Token | Light | Dark | Use |
|---|---|---|---|
| `--bg-page` | `#ebecec` | `#0a0807` | Page background under `--page-fill`; nested panels inside a card |
| `--surface` | `#fdfdfc` | `#16110e` | The flat value of a card (its material is `--card-fill`), the side panel, filter pills |
| `--surface-inset` | `#f2f3f2` | `#1e1713` | A panel inside a card (claims, permissions, nested rows), a day's row in the timeline, a disabled button |
| `--surface-raised` | `#ffffff` | `#211a15` | Popovers, dropdowns, menus (with `--shadow-card`) |
| `--sidebar-bg` | `#d6d8d9` | `#0d0a08` | The flat value of the sidebar (its material is `--rail-fill`) |
| `--sidebar-hover-bg` | `#ced1d3` | `#1f1813` | A hovered nav item. The current item is a plate (`--nav-active-fill`) with a lamp on its left (`--lamp`) |
| `--field` | `#f2f3f2` | `#1e1713` | The fill of an input, select, textarea, the tenant selector, a code editor. Focus lifts the field to `--surface` with an ink border |
| `--field-hover` | `#e8eae9` | `#281f19` | A hovered field |
| `--code-bg` | `#f2f3f2` | `#0d0a08` | Code blocks |
| `--selection-bg` | `#f3d3b8` | `#5a3d29` | `::selection` |
| `--backdrop` | `rgba(22,26,29,0.45)` | `rgba(4,3,2,0.7)` | Behind a dialog or the mobile drawer |
| `--border-subtle` | `#e7e8e8` | `#261d18` | Dividers inside a card that is not a table |
| `--border-default` | `#d8dbdb` | `#352a22` | Outlines of menus and boxes, dividers between sections (decorative, no contrast requirement) |
| `--border-strong` | `#71777a` | `#8d7a69` | A boundary that must be seen (3:1): a bordered control that is not an input |
| `--border-input` | `#71777a` | `#8d7a69` | The 1.5px line of inputs, selects, textareas, the secondary button, filter pills, menu buttons (3:1 on `--surface`, `--field`, `--field-hover` and `--sidebar-bg`) |
| `--text-primary` | `#1a1c1e` | `#f7f0e8` | Body text, values, titles, the wordmark; the fill of the active filter pill and of the secondary button's hover border |
| `--text-secondary` | `#464a4d` | `#c9bcae` | Labels, hints, table headers, nav items |
| `--text-muted` | `#54595c` | `#b3a597` | Placeholders, disabled text, the ID under a name, nav group labels: the quietest text that must still be read (4.5:1 on every surface, the sidebar included) |
| `--accent` | `#8f4311` | `#f0b98d` | Copper: links, an ID that is the record's name, accent outlines, what is switched on |
| `--accent-hover` | `#74350b` | `#f7d0ae` | A hovered link |
| `--on-accent` | `#ffffff` | `#1c130d` | Text and the toggle knob on `--accent` (dark: near-black on the light copper) |
| `--accent-subtle` | `#f7e6d8` | `#35251a` | Accent fills: tags |
| `--accent-text` | `#7a390e` | `#f6cba7` | Text on `--accent-subtle` |
| `--accent-border` | `#d69a6d` | `#7d5a40` | Outline of an accent-filled chip or tag, the ring of a selected (not focused) card. 2.3:1 on surfaces: never a focus indicator |
| `--focus-ring` | `#8f4311` | `#f7d9bf` | The one focus indicator: `outline: 2px solid` (offset 2px around a control and around a field, -2px inside a nav or menu item). 3:1 on every surface, checked |
| `--btn`, `--btn-hover`, `--on-btn` | `#26292b`, `#131516`, `#fdfbf8` | `#f0dcc8`, `#fffaf4`, `#1c130d` | The flat value of the primary button, graphite in light and ivory in dark; its material is `--btn-fill`. Also the active page number |
| `--success`, `-subtle`, `-text`, `-border` | `#2a7a35`, `#e6f1e1`, `#1f5f26`, `#8ac48e` | `#7cc48a`, `#18271b`, `#9bd9a7`, `#37613f` | Positive state: FAPI 2.0 chip outline, "created" banner, GET badge |
| `--warning`, `-subtle`, `-text`, `-border` | `#7d5a00`, `#f8eec9`, `#664900`, `#cfae4a` | `#e6c45c`, `#2e2610`, `#f0d582`, `#74601f` | Attention: secret rotation chip, drift panel, PATCH badge |
| `--danger`, `--on-danger` | `#b3261e`, `#ffffff` | `#ff8377`, `#1c1b19` | Destructive: danger card outline and title, invalid field border, the solid danger button |
| `--danger-subtle`, `-text`, `-border` | `#fae7e4`, `#921d16`, `#e59a92` | `#3a1815`, `#ffa79e`, `#85332b` | Danger fills and the outline danger button text |
| `--info`, `-subtle`, `-text`, `-border` | `#45596b`, `#e6ebef`, `#3a4c5c`, `#a3b4c2` | `#a9b8c6`, `#1d2429`, `#bccad6`, `#46545f` | Informational banners and badges: steel blue, so a notice is never taken for a warning or for copper. A link inside a banner is **underlined** (`.banner a`) |
| `--toggle-track-off`, `--toggle-knob-off` | `#7a7369`, `#ffffff` | `#8d7a69`, `#f7f0e8` | A switch in the off position (on: `--accent` / `--on-accent`) |
| `--logo-swatch-light`, `--logo-swatch-dark` | `#fffdf9`, `#1c1b19` | same | The login forms' sheet of each scheme, behind a tenant logo preview (Security › Branding); the same in both console themes because the preview shows the logo where it is seen |
| `--select-chevron` | image | image | The `<select>` and tenant-selector chevron, drawn in `--text-secondary` (an image cannot read a `var()`) |
| `--shadow-card` | lit upper edge, white halo, two soft drops | lit upper edge, black contact line, one deep drop | Every `.card`, menus and popovers (`--surface-raised`) |
| `--shadow-sheet` | a hairline and a wide drop to the left | the same, the hairline in copper | The side panel |
| `--shadow-sm` / `-md` / `-lg` | `rgba(38,46,52,…)` | `rgba(0,0,0,…)` | The older elevation steps: `-lg` for the mobile drawer, `-md` for suggestion lists |
| `--ch-*`, `--cel-*` | GitHub Light-derived | GitHub Dark-derived | Syntax highlighting (`src/styles/code-highlight.ts`, `cel-highlight.ts`); every one passes 4.5:1 on `--code-bg` and `--bg-page` |

Non-colour tokens (`src/styles/theme.ts`): `--font-family` (`'Wix Madefor Text'`, then the
system face: the site's text face, served by the console itself, in Latin and Cyrillic at 400, 500, 600 and 700),
`--font-mono` (`'JetBrains Mono', 'Fira Code', monospace`; `index.html` loads JetBrains Mono as the
site does); `--spacing-xs` 0.25rem, `-sm` 0.5rem, `-md` 1rem, `-lg` 1.5rem, `-xl` 2rem;
`--transition-fast` 0.15s, `-base` 0.25s, `-slow` 0.4s.

Shapes: the site's rounded corners one step tighter, for the console's denser controls (the site
and the forms use 14 / 24).

| Token | Value | Use |
|---|---|---|
| `--radius-sm` | 8px | A small inline thing: a key cap, an inline code chip, a focus ring around a text link |
| `--radius-md` | 12px | Fields, buttons, the tenant selector, nav items, menu items, the row menu button |
| `--radius-inner` | 16px | A box inside a card or the panel: a menu, a popover, an editor box, a banner, a code block, a wizard section |
| `--radius-lg` | 20px | Cards, the table card, the side panel's free edge, dialogs |
| `--radius-pill` | 999px | Chips, tags, badges, filter options, the search field, the method badge |

Type: the page title is 500 at `--text-4xl` with `-0.03em` tracking; a panel's title is 600 at `--text-2xl`. Table headers, form
labels and the small labels inside a card are sentence case, `--text-sm`, 500, `--text-secondary`. The group labels of the sidebar and of
a settings rail, and the tenant label, are the only capitals: `--text-xs`, 600, `0.14em`, `--text-muted`. A name in a table is 600 with
its ID under it in `--text-muted`; an ID that is the record's only name is in `--accent`. Numbers in tables are tabular. Buttons are 700.

Theme-independent scales, defined once in `index.html` (bare `:root`) and inherited everywhere:

| Token | Value | Use |
|---|---|---|
| `--text-xs` | 0.75rem (12px) | Chips, badges, nav group labels, hints. **The smallest size in the console**: nothing is set below 12px |
| `--text-sm` | 0.8125rem (13px) | Secondary text, table headers, form labels, the filter bar, a record card's subheading |
| `--text-base` | 0.875rem (14px) | Body, inputs, buttons, nav items, table cells |
| `--text-md` | 0.9375rem (15px) | A row title in a list |
| `--text-lg` | 1rem (16px) | A card heading, `.btn-lg` |
| `--text-xl` | 1.125rem (18px) | An empty-state heading |
| `--text-2xl` | 1.25rem (20px) | `.card-title`, the brand wordmark |
| `--text-3xl` | 1.5rem (24px) | The page title below 720px |
| `--text-4xl` | 2rem (32px) | The page title |
| `--z-dropdown` | 20 | A menu, listbox, suggestion list or tooltip over its page |
| `--z-backdrop` / `--z-drawer` | 150 / 200 | The mobile drawer's backdrop and the drawer; the side panel and its backdrop share these layers (the two are never open together: the sheet covers the drawer toggle) |
| `--z-modal` | 1000 | A dialog and its backdrop (`confirm-dialog.ts`, the users' password popups) |
| `--z-toast` | 1100 | A toast, above a dialog (reserved; nothing uses it yet) |

The shared styles (`components.ts`), the shell and the shared components use the scale; the
older screens still carry literal sizes and move to the scale as they are redesigned, except that
every size under 12px has already been replaced by `--text-xs`.

Motion: `index.html` and `theme.ts` both carry a `prefers-reduced-motion: reduce` block that
zeroes every animation and transition (the one in `theme.ts` is needed because a document rule
does not reach into a shadow root).

Deliberate literals, the only ones in `src/`: the theme sketches in `theme-thumb.ts` and the swatches in
`theme-token-controls.ts` draw the *login forms'* page colours (`#fffdf9` sheet, `#1c1b19` ink,
the `color-mix` brand tints) so a preset looks the same whatever the console theme is; the brand
swatches in `theme-token-controls.ts` are the preset colours themselves. Nothing else.

### Materials

A flat token above is what text contrast is checked against; the tokens here give the same thing a surface.
They are gradients, shadows or pictures, so a component uses them only through the shared blocks in the last
column. A theme without a backdrop sets the picture tokens to `none`.

| Tokens | Light | Dark | Painted by |
|---|---|---|---|
| `--page-fill`, `--sky`, `--sky-stars`, `--sky-opacity` | pale steel, no sky | near-black, veins and stars in the top right corner, faded out before the cards | `shellStyles`: `.app-layout`, `.main-content::before` |
| `--deck`, `--deck-width`, `--side-deck`, `--side-line` | hull plates with seams | the limb of a planet, stars | `.main-content::after` (the space a short page leaves), `.app-layout::after` (right of the content on a wide window). Both are flex items, so they never lie under a card |
| `--rail-fill`, `--rail-edge`, `--seam`, `--seam-light`, `--nav-foot-line` | brushed steel, a warm light along the edge | smoked glass | `railStyles`: `.nav-panel`, `.seam`, `.nav-footer` |
| `--nav-active-fill`, `--nav-active-shadow`, `--lamp`, `--lamp-glow` | a raised white plate, an orange lamp | a copper tint, a bright lamp | `currentItemStyles`: the current item of the sidebar and of a settings rail. `--lamp` is also the 3px mark of the open row |
| `--mark-dot` | `#155e75` | `--accent` | the dot of the Versola mark |
| `--header-plate`, `--header-groove`, `--header-groove-light`, `--header-cut`, `--header-scrim` | a white plate with a groove under it and a slanted joint before the actions | no plate, a dark scrim behind the words | `pageHeadStyles`: `.page-head`, `.page-head-text` |
| `--card-fill`, `--card-edge` | porcelain, a rim from white to grey | obsidian, a rim lit from above | `cardStyles`: the rim is the second background layer under a transparent border |
| `--card-head`, `--line-row`, `--etch`, `--row-hover`, `--row-selected` | a grey band, a line with light under it | a copper band, a dark line with light under it | `rowStyles` (tables) and `recordStyles` (a record card's head) |
| `--btn-fill`, `--btn-fill-hover`, `--btn-shadow`, `--btn-secondary-fill` | graphite; a white plate | ivory; a dark plate | `buttonStyles` |

The pictures are `public/console/*` and the face is `public/fonts/*` (SIL OFL), addressed as `/console/…` and
`/fonts/…` in `index.html`; `vite.config.ts` makes them relative in the operator's build. **The partner edge serves no
such files**, so in the partner's build the pictures are data URIs and the face is dropped: that console's text is
in the system face. `npm run check:bundles` fails if its page refers to a file.

**A row's light belongs to the row.** Hover, the etched line and the open row's mark are painted on the `tr`, never on
its cells: between the phone cards and the full table the cells are separate tiles, and a background on each of them
shows as a row of boxes.

### Contrast

`npm run design:contrast` checks every pair the console relies on (text on each surface, the field
fills and the sidebar tint included; accent as text and as a boundary on every surface; `--focus-ring`
on every surface it can sit on; `--on-btn` on the ink button, `--on-accent` on the accent; the active
filter's page-coloured text on ink; `--border-input` on `--surface`, `--field` and `--field-hover`;
badge text on badge fills; syntax tokens on `--code-bg`). The 212 required pairs all pass in both
themes. The `*-border` outlines on `*-subtle` fills are
1.7–2.2:1 and are listed as informative: the badge's text carries its meaning, the outline is
decoration. `--focus-ring` against the solid `--accent` and `--danger` fills is informative too:
no colour is 3:1 against both white and the accent, which is why the outline is offset 2px
and the gap shows the surface.

## Theme mechanism

- The stored choice is `localStorage['versola-theme']` = `auto` | `light` | `dark` (default
  `auto`; a `light`/`dark` stored before `auto` existed still works).
- `index.html`'s inline pre-paint script resolves `auto` through
  `matchMedia('(prefers-color-scheme: dark)')`, sets `data-theme` (the painted theme) and
  `data-theme-pref` (the choice) on `<html>`, synchronously, before the first paint. `color-scheme` is set per theme so native controls and scrollbars follow;
  `<meta name="color-scheme" content="light dark">` says both exist.
- `src/utils/theme.ts` is the API: `getStoredPreference()`, `getResolvedTheme()`,
  `setThemePreference(pref)`, `watchSystemTheme()` (called by `admin-app`; repaints on an OS change
  while the choice is `auto`), and the `versola-theme-change` event (detail: the painted
  `ThemeName`) for the few components that cannot follow by CSS alone.
- The switcher is `versola-theme-switcher` in the sidebar footer: an icon button (a computer with
  a phone for Auto, a sun for Light, a moon for Dark; accessible name `Colour scheme: <choice>`) that opens a listbox.
  Keyboard: arrows open and move, Enter/Space pick, Escape closes and returns focus, Tab and an
  outside click close. It is the login forms' control (`forms/shared/scheme-toggle.tsx`) in Lit.
- Tests: `src/utils/theme.test.ts` (Vitest), `tests/theme-switcher.spec.ts` (keyboard,
  persistence, OS follow via `page.emulateMedia`), `tests/accessibility.spec.ts` (axe over every
  list screen with Auto on a dark and a light OS, Light and Dark).

## Shell

`versola-admin` lays out a flex row: `versola-navigation` (250px, sticky) and
`<main class="main-content">` (padding 2rem, max-width 1680px), with the backdrop around them. Both consoles take the
shell from `src/styles/shell.ts` (`shellStyles`, `railStyles`, `currentItemStyles`, `pageHeadStyles`). Below 768px the sidebar is an
off-canvas drawer opened by the `versola-nav-toggle` in each page header, with a `--backdrop`.

Sidebar, top to bottom: brand (the V-and-dot mark from `versola-logo`, drawn with
`--text-primary` and `--mark-dot`, followed by the website's monoline wordmark SVG
(`Wordmark.astro` of versola-website) in `--text-primary`, 20px tall; the favicon is the mark
alone on a light tile, in both themes), tenant selector (looks like every other field: `--field` fill, the 1.5px line, chevron at
the same inset), the nav (`Tenant`, `Global` as group labels; items are buttons
with `aria-current="page"` on the active one; hover is a `--sidebar-hover-bg` fill, the current one is a
raised plate with a lit lamp on its left, the weight never changes so the label's width never shifts, and it is scrolled
into view when the list is taller than the window; 44px tall in the drawer), and a footer that stays put:
the `Theme` row with the switcher, `My Security`, `Log out`. The brand and the tenant stay on top too: only the list between them and the
footer scrolls, with a thin, always-reserved scrollbar (below 480px of height the whole panel scrolls); with
every permission the whole list fits at 1440×900.

**Partner shell.** The partner console is a second entry (`partner.html` → `src/partner/`, bundle
`versola-partner.js`) on the same tokens and components; `partner.html` carries an identical copy of the
theme tokens, which a unit test compares with `index.html`. It is `versola-partner-console` with
`versola-partner-navigation`: the operator's sidebar with the logo and wordmark alone in the brand row (the shared `versola-wordmark` next to `versola-logo`) and,
in the slot where the operator's shell has its tenant selector, a read-only card of the same weight (`--field`
fill, 1.5px line, no chevron) with the partner's initial, its name in `--text-primary` and `Partner console` in
`--text-secondary` under it; then the signed-in member and their level,
a `Partner` section (Overview, Clients, Resources, Edges, Sessions & revocation, Audit), an `Organisation`
section (Team, Settings) that only an admin sees, and a footer with the theme switcher and `Log out`
(the edge's fixed `/partner/logout`; sign-in is `/partner/login`, which the console's 401 handling and the No access page's Try again use: the edge has no `/login` or `/logout` of its own). Every URL is `?view=<item>` plus the same record route (`id`, `edit`, `new`, `layout`).
Full-page states replace the shell: `versola-partner-no-access` (signed in, not on the team: the masked
identifier, "nothing was sent anywhere", Log out / Try again) and the load error with Retry. A suspended
partner gets a `warn` banner on top of every screen and no write controls; a write that central cannot take
answers inline ("Central is unavailable right now, so nothing was saved"). `src/partner/**` never imports
`central-api.ts`, `admin-app.ts` or an operator view (a unit test greps the sources), and the two consoles are two
builds (`npm run build` runs `vite build` and `vite build --mode partner`), each one self-contained file, so the
partner's `versola-partner.js` shares no chunk with `versola-admin.js`. The guarantee is on the output:
`npm run check:bundles` (a CI step after the build) fails if `dist` holds anything but those two files or the
partner file mentions `/configuration/`, `/users/`, `permissions/me` or `/central/`, so a shared util cannot
carry an operator path into a partner's browser. **A partner has no way to choose, or see, "first-party"** as an edge, a group
kind, an owner or a binding: the edge fixes the group from the partner's certificate, so Add edge takes an ID and a public URL, the
client wizard has no owner or edge field, and the group is only told, as a locked row. Three guards keep it so: a unit test greps the
sources of `src/partner` and of every file it imports (`no-first-party.test.ts`) and the built file when there is one, `check:bundles`
greps the built partner file for `first-party`, `groupKind`, the Owner step's copy, and a Playwright spec walks every view, editor and
wizard step, shadow roots included (`tests/partner-console/no-first-party.spec.ts`); after each partner-console spec, every write its
page sent is checked against the contract table in `tests/partner-console/write-contract.ts` (only contract fields, never a group, a
group kind, an owner, a binding or a party). Reference: `partner-app.ts`, `partner-navigation.ts`, `views/partner-no-access.ts`.

Page header: `content-header` with `title`, an optional `description` (one line under the title)
and the single primary action in its `actions` slot. A record page uses `versola-record-header`
instead (see below), and an editor or a wizard a `.form-header.page-head` with an `h1`: all three stand on the same plate
(`pageHeadStyles`) and all three carry the drawer's `versola-nav-toggle` on a phone. Breadcrumbs exist only on record pages: `List › Record`, the list a link.

## Page patterns

**List.** `content-header` (title, `+ Create X` as the only primary action) → optional banner
(a created secret, an error) → toolbar (a `search` input, max-width 28rem, and a
`versola-filter-bar`) → `versola-data-table`, or `versola-empty-state` when there is nothing or
nothing matches, or `versola-loading-cards` while loading, or `versola-error-card` with Retry.
Rows open the record; the row menu holds Open, Copy ID and Delete. Below 640px of room the table is a
stack of cards; from there to 940px a table of six columns or more sets each row as its name and then its other cells three in a line. Reference: `clients-list.ts`.

**Table + panel (small entities).** The list above, and the record in `versola-side-panel`
next to it: an entity with at most two editable groups and no wizard (Scopes, Permissions,
Roles, Tenants, Edges, Cells; later JWKS keys, OTP templates, authorization detail types) never gets a
page of its own. A row click, Enter on the row's `.row-link` or the row menu's Open selects the
row (`selectedKey`) and opens the panel in view mode: kind label, title, ID with copy, chips,
`Open page`, Close; then the same `versola-record-card` groups a page would show, each with its
Edit, the read-only reverse references (Requested by, Granted by, Linked tenants), Fixed with its
reasons, the danger card last. Edit turns the same panel into the group editor (breadcrumb
`Record › Edit <group>`, modal with a backdrop, footer Cancel / `Save <group>`); the page's one
primary action opens it in create mode (`Create <entity>`), which lands on the new row selected.
While an editor is open the list passes no `selectedKey`: the row behind the backdrop is not drawn
selected (a second active element); the selection returns when the editor closes.
Escape and Close return focus to the row (`versola-data-table.focusRow`). The URL carries the
state so a reload restores it: `?view=scopes&id=profile`, `&edit=claims`, `&new=1`; `Open page`
adds `&layout=page` and renders the same groups under a `versola-record-header` for sharing and
docs. Reference: `scopes-list.ts`; the pattern's mockups are the approved UX proposal.
An editor with many fields still opens in the panel, `wide`: Edges' *Overload protection* (`edges-list.ts`,
`overload-policy-editor.ts`, rules and messages in `utils/overload-policy.ts`) is a patch over the
deployment, so every field is optional, empty means "inherit", and the built-in default and its
environment variable are written under the field; rare fields sit under a native `<details>` "Advanced";
a mode is a segmented control (`segmentedStyles`) with one line on the chosen value; the footer's
`Reset to deployment defaults` (left) sends `{}` after a confirmation.
Edges' *Access log* (`access-log-policy-editor.ts`, `utils/access-log-policy.ts`) is the same pattern with no environment
base: empty means the edge's built-in default, written under the field, and the footer's `Reset to defaults` sends `{}`.
Edges' *Rate limits* (`rate-limit-policies-editor.ts`, `utils/rate-limit-policies.ts`) is a *list* editor in the same panel: one
`editor-box` per policy (name, mode segmented control, count-by checkboxes, scope select, window rows, burst and cost under
`Advanced`), `Add policy` at the end, nothing saved until `Save rate limits`; an empty required field stays quiet until the first
submit; `Enforce` is not offered while the edge only counts, and shows only on a policy that already has it. The footer's
`Remove all policies` sends `{"policies": []}` after a confirmation.
A limit declared by the owner of an API (`declared-rate-limit-editor.ts`, `utils/declared-rate-limit.ts`) is the single-limit form of the
same editor, used inside an existing page and **folded by default**, because it is rarely changed: the *Rate limit* `editor-box` of an
endpoint in Edit endpoints, and the *Rate limits* box of Edit audience, which folds again per client. A fold is a `details.fold` (`editorStyles`):
the title with what is set beside it (`No limit`, or `Shadow · 600 / 60 s · each user · burst 50`), opened by itself when a field is wrong
after a save was tried. Nothing set (`Set a limit`) is the default and sends nothing; a limit starts in `Shadow`; `Remove limit` leaves the
member out of the written endpoint and the client out of the list of audience limits. Count-by is a select whose options depend on the owner
(an audience client cannot be counted by client). The record shows the endpoint's limit as a tag in the table and the audience limits as
one line per client under the audience tags.

**Record (view first).** `versola-record-header` (breadcrumb, title, meta row: ID with copy,
kind chip, status chips, created) → a status banner when the page can say something about the
whole record (`.banner`, `.banner.ok`) → one `versola-record-card` per group of settings, each
with its own Edit that opens only that group as a page with Cancel and `Save <group>`; settings
fixed at creation sit in a card with the `Fixed` lock, each row with its reason (`By type`) →
`versola-danger-card` last, named for what it deletes. Reference: `clients-list.ts`
(`renderClientView`).

**Search-first record (Users).** There is no list-all endpoint, so the list is a search (field select
with auto-detect, input, `Search`; an empty state before the first search) and the record page loads
its user by ID, so `?view=users&id=<id>` opens from a reload and `&edit=identifiers|roles|claims` opens a
group editor. The page has tabs (see *Record with tabs*): **Profile** (identifiers, claims, security actions, Fixed and the
delete card last), **Roles** (the roles in the selected tenant) and **Devices** (signed-in devices, apps with access, passkeys) and, with `audit:read`, **Activity**;
Profile opens first, `?tab=roles|devices|activity` opens another, and an editor replaces the whole record as before, returning to the tab it
was opened from. There is no Sessions tab: auth stores a session as part of a device, so it would repeat Devices. The record carries the record-view groups plus two live parts that load and fail on
their own (a part's error is inline with Retry, never a page error): *Signed-in devices*, one row per user
agent as auth stores it (user agent → at most one SSO session → the clients entered during it; the
device line says when the session expires, the idle timeout when there is one, and until when the device
is remembered; a signed-out device stays listed by its user agent's name until it is forgotten, with
**Forget device** beside it, and a refresh token whose session no device names shows as an unnamed
signed-out device), and *Apps with access*, one row per
refresh token. All nested device tables share one column grid so dates line up down the page. The
wording is fixed: **Sign out** for sessions, **Forget device** for a remembered user agent, **Revoke** for offline access (the refresh token, shown as an
`Offline access` chip followed by an `Apps with access` text link to the Apps card), never "long-lived" or "invalidate". No counters
anywhere. Delete user is the danger card with a D5 confirm that names the user and the consequences.
Reference: `users-list.ts`, `user-record.ts`.

**Record with tabs (User).** A record whose groups are too many for one scroll, and fall into a few kinds of question
(who is it, what may it do, where is it signed in), is split into tabs under the record header, above everything the
header says. `versola-tabs` draws the bar and the one panel; the record decides which tab is selected (`RecordRoute.tab`,
written to the URL as `?tab=<id>`; none or an unknown id is the first tab, which is left out of the URL) and renders only the selected tab's
cards into the panel, so a tab whose data is costly loads nothing until it is opened. Rules: tabs are named by a noun, never carry a
count, and a record has two to five of them; the danger card is the last card of the first tab, not a tab of its own; the
page's actions and its banner stay above the bar; an editor (`&edit=`) is a page state that replaces the record, tabs
included, and returns to the tab it came from; a tab that needs something the page lacks (a tenant) stays in the bar and says what it needs.
Accessibility: `role=tablist` named by `label`, `role=tab` buttons with `aria-selected` and `aria-controls`, one `role=tabpanel`
labelled by the selected tab; roving `tabindex` (one tab in the tab order; the arrows, Home and End move focus and wrap);
**activation is manual** (Enter, Space or a click select), so moving along the bar loads nothing; Tab leaves the bar for the panel,
which is itself focusable. The selected tab is accent text on a 3px `--accent` bar over the bar's `--border-default` line, a hovered
tab goes to `--text-primary`, focus is the 2px `--focus-ring` outline inside the tab; each tab is 44px tall; below 768px the bar
scrolls sideways inside itself and the page never does. Reference: `user-record.ts`, `tabs.ts`; tests `tests/user-tabs.spec.ts`.

**Record with a nested table and a master/detail editor (Resources).** A large entity whose main
content is a list of its own (a resource's endpoints) keeps the record-view rules and adds two things.
The list is a table *inside* a record card (`versola-resource-endpoints-table`), whose columns answer the
questions an operator asks without opening an editor (which request, who may call it, what step-up, what
is added to the forwarded request); below 720px of room each row is a card and each cell names its
column. The card's one button is `Edit endpoints`, which opens `&edit=endpoints`: the list on the left
(method, path, `new` / `edited` markers, which rules each row carries) and the selected row's panels on the
right (Request, Who may call, Step-up, Inject), a bar at the bottom that names what is not saved yet
(`Not saved yet: GET /x (new), POST /y (edited)`) and Cancel / `Save endpoints`. Edits only change drafts;
Save sends the removed IDs and the new and edited rows in one request, an edited row under its own ID.
Removing a row that something refers to says what loses it. Small groups (General, Audience) sit side by
side; the secret and Fixed cards pair the same way; the page has no primary action; the ID is the title in
mono (`idAsTitle` on the record header) and a banner carries the secret that create and rotate return,
once, asking before the operator leaves without saving it. Create is a single form (the endpoints are added
on the record, where the permissions that guard them are visible). Reference: `resources-list.ts`,
`resource-record.ts`, `resource-endpoints-editor.ts`.

**The Activity tab of a user (a long, live view in a tab).** The last tab of the user record, `?view=users&id=<id>&tab=activity`,
in the bar only for an admin who holds `audit:read` (a link to it without the permission opens Profile; a report that answers 403
says so inside the tab). Its view state, the interval, filters, cursors and open event, is the route's `params`, which `admin-app` writes
to the URL as plain query parameters and takes out again when another tab is chosen, so *Copy link to this view* reproduces the view. The
tab (`user-activity.ts`, `activity-timeline.ts`, `activity-event-panel.ts`, `activity-range.ts`) is rendered only while it is open, so
the report is not asked for before: period pills (`segmentedStyles`, `aria-pressed`) with the window in words and the copy-link icon
button; a custom range popover (explicit `1 Nov 2026` and 24-hour `14:30` fields read in the zone shown, inline errors tied to the
field, focus held inside, Esc back to its button); four summary cards that are buttons and set the timeline's filters; a *Needs
attention* list; two small tables; and the timeline card: refresh icon button with the time it was read, the Local / UTC switch
(remembered in `localStorage['versola-time-zone']`; `utils/zone-preference.ts`, times by `utils/date-format.ts`), search, Result and Client
selects, `versola-filter-bar` category pills, removable filter chips with *Clear all*, a `<table>` grouped by day whose rows are selectable
(`aria-selected`, a real button in the row, focus returns to it), and a pager of Newer / Older (the API's `nextCursor`, a stack of cursors
for Newer, no jump to a page number; a page change is announced in an `aria-live` region). A time says its zone in the column header and
carries both zones in its `title`; a flag emoji is always followed by the country name and code (`utils/country-flag.ts`). The event opens in
`versola-side-panel` with `overlay` (the panel covers the page instead of making room for it, because the table is wide). A scrollable table
wrapper that has nothing focusable inside is `tabindex="0"` with a role and a name, so a keyboard user can scroll it.
Reference: `user-activity.ts`; tests `tests/user-activity.spec.ts`.
The other times of the user page (devices, sessions, passkeys; `when()` in `user-record.ts`) are read in the browser's own zone through the same
`utils/date-format.ts`, in the same English text in every browser, each with the offset in force at that time (`Nov 4, 14:50 (UTC+5)`,
`Nov 4, 09:50 UTC`); a date alone has none. Tests `tests/local-times.spec.ts`.
The *Sign-in handoff* card of a cell (`cells-list.ts`) follows the same rule, because its times (since when the key is in use, when a replacement takes over) are compared with central's schedule and logs: `formatWithOffset`. The other dates of the Cells screen are plain `formatDateTime`, without an offset.

**Record that is its own editor (Forms, Themes).** A record whose whole content is an editor keeps the
record header (ID as the title, kind, status chips) and skips the view-then-edit step: the page is the
editor, with a live preview pinned beside it (`versola-preview-pane`: 500px at 1440, 340px at 1024, 560px
for a theme's login form, a collapsible band above the controls below 900px; the previewed page is scaled to
the room it has). Nothing is saved until the one primary action: a **form**'s is `Save as new version` in the
header (saving stores a version without activating it; `Set active` on any stored version lives under the
Versions tab, with a "stored but not active" warning and no delete, because the API has none); a **theme**'s is
`Save theme` in a bar that sticks to the bottom of the page with Cancel and names what is not saved yet
(`Unsaved: brand colour, shape`), Delete is the last card, disabled with the clients that block it. Leaving
with edits asks (`confirmDiscardDraft`). Forms: tabs `Texts` (ONE JSON editor for all languages, `{ "en": { "<key>": "..." }, "ru": { ... } }`, the shape of
`forms/<name>/<name>.i18n.json`: a compact read-only summary above it names the languages present and the keys each
lacks with `+N`; problems are listed under it in an `aria-live` region and the typed text is kept; a Language
switch in the preview toolbar picks the language the preview shows), `Style`, `Script`,
`Properties` (custom forms only: a built-in form's states come from central) and `Versions`; the tab is
`?edit=<tab>`. Themes: a theme is one of two things. **CSS alone**: a ready-made look (`templates` in what
central serves) is a stylesheet copied into the theme; its CSS is then the only thing to edit (one CSS card, no Look, no
Advanced), a client's Appearance offers nothing over it, and saving sends no `tokens`. A stylesheet of the operator's own
stored without tokens is the same kind. **A base theme** with values, described below. The first card starts either: cards of
the looks with a close-up of the material in the scheme the preview shows (`src/assets/materials/<id>-<scheme>.avif`,
480x192), then a wrapping row of pills, one per base theme, each with its brand colour as a dot, the selected one filled and
no thumbnail, since the preview shows the result; under them a one-line hint. Going from one kind to the other asks first
when it would lose something written by hand (`src/utils/materials.ts` tells a look by its CSS). For a base theme: a built-in theme is never "dark" or "light", the
Colour scheme control and the preview's Light/Dark are the only place the scheme shows. Look (each overridden token with
an `Overridden` badge and Reset, `Clear overrides`) and an Advanced card after Look: Token overrides (rows of one token each; the
token list, its nine groups, kinds, descriptions and defaults come from central, `GET /configuration/themes/variables`,
and the select is grouped by them with the description and default under it; a colour that is a pair has Light and Dark
inputs and a "Same for both" toggle, a length is a number in px, a shadow, weight or font is text; every kind is validated
by `src/utils/theme-variables.ts`) and Custom CSS (the last resort: collapsed behind "Add custom CSS" while empty, open when
the theme has CSS; a `versola-code-editor` (css), the hint that most things are tokens above and that its rules win, with
contrast and small screens the author's, and the variables a rule may target; the preview includes both, the unsaved bar
names "token overrides" and "custom CSS"). The list shows a look by its
name and picture (`Edited CSS` once it was changed), another stylesheet as "Own CSS". "Used by" is computed in
the console from the tenant's clients (central has no usage endpoint). Lists are tables with a kind filter and
no counters: forms say `en ru +1` or `Missing: ru, kk`, themes say `Overrides: brand, shape +1`. Reference:
`forms-list.ts`, `form-record.ts`, `themes-list.ts`, `theme-record.ts`.

**Wizard (create).** The step list, step heading, form-with-aside layout, plan of fixed rules, review groups and segmented choice of the two partner wizards come from `wizardStyles` in `styles/components.ts` (the aside's width is `--wizard-aside-width`); `client-form.ts` keeps its own, which has diverged. Stepped, with a step list on top, each step a stack of bordered panels
(title, one-line subtitle, body), a rule the type sets shown as a locked row (lock icon, text,
reason), and a review step in the page's own groups with `Change` back to the step that sets it.
Reference: `client-form.ts`.

**Owner step and fixed rows (client wizard).** A client is owned by the operator or by a partner. The first
step of the wizard asks the type first (the kind cards and the plan the type sets) and the owner below them,
right above the action row (`First-party` or `Partner` with a typeahead of partners; a suspended one is
listed as "suspended"); the plan under the cards follows the owner chosen below it ("Web app, owned by
<partner>, sets:"). The review lists Owner after Type. Choosing a partner does not hide fields, it fixes them:
the service kind is disabled with its reason, and the plan under the cards lists the rules as locked rows
(lock icon, text, reason): the group certificate or private_key_jwt the partner uses (with a note that it may
also use the other, when its limits allow both), served by the edges of
its group, PAR, certificate-bound tokens (with the group certificate; bearer with a key), and for a device client DPoP on (the device holds its tokens, so
DPoP is their only sender-constraint; DPoP-bound tokens live at least an hour, so a partner whose access token
cap is lower is told to raise it first) and App Link redirects, and the token lifetime cap. **One fact appears once on the step:** the
type panel keeps the protocol facts, and the Owner section keeps only what the type panel does not say (consent
required and names the partner, scopes within the partner's list, redirect URIs under its domains, a suspended
partner). **Consent follows from the owner and from nothing else:** a first-party client has no consent at all (the
owner hint says users are not asked), so step 3 shows no consent section and the wizard has no switch for one; a
partner's client always has one, and step 3 shows its Consent section (settings and branding). Switching the owner back
to First-party drops the consent flow and the theme set for the partner. The client record shows the owner as read-only
text (`Owner` row of the Ownership card, which has no Edit for a client without consent); a client that has a consent
flow keeps its consent settings editable under the same card, with the owner above them as text. A partner is held to the same limits as the operator's own clients: central's rule (an access token lives at most 24 hours, at least 1 hour when DPoP-bound) applies in the wizard, the record's editor, the defaults in Settings and the partner API, and the operator's cap can only narrow it (`partnerAccessTtlError`). Scopes and redirect URIs are filtered to the partner's limits; a URI outside its
domains and a refresh lifetime above its cap are refused inline (the typed value stays as typed), not clamped and not found out after submit. The same locked-row
treatment is how the partner console shows what the operator set (`Operator` / `Your group` marks on record
rows, `plan-line` in the editors). Reference: `client-form.ts` (`renderOwnerSection`, `applyPartnerRules`),
`client-kind-step.ts`, `utils/partners.ts` (`partnerKindPlan`).

**Approval diff.** A partner's request (a new client, a change) is a record in the operator's Approvals tab:
the requested values against the registered ones in a `role="group"` named "Requested against registered",
one `.diff-row[data-field]` per field (`display: contents` rows so the grid stays one table: label, registered,
requested; the cells' padding and separators are set on `.diff-row > div`, since a rule on `.diff > div` reaches only the header), and a mark on each requested cell, `within limits` or `needs operator`. A field that appears on
the consent screen (name, logo, scopes) is always `needs operator`, whatever the limits say. Under the diff:
the consent preview (`client-consent-preview` when central has a consent form, a static sketch otherwise),
a note field, and `Approve as requested`, `Approve with overrides…` (the rows that need the operator become
inputs) and `Reject` (a note is required: the partner reads it). A decided request drops the buttons and shows
who decided, when, and the note. Reference: `partner-approvals.ts`, `approvalDiff` in `utils/partners.ts`.

**One-time token page.** Anything shown once (an edge enrollment token, a
resource secret) is a `banner ok key-banner` on the record the action ended on: a title that says it is shown
once, one `pre.secret-value` per secret (`tabindex="0"` and `role="region"` with a label when it can scroll, so
a keyboard user can reach it), Copy buttons with a `role="status"` feedback line, and a `Done` / `I've saved it`
button. While it is showing, leaving the record asks first ("Leave without saving the token?"), and a reload
loses it, which is the point. An unused token is revoked from the record, never re-shown. Reference:
`partner-edges.ts` (`renderBanners`), `partners-list.ts`.

**Group editor and simple forms.** A page state, not a modal: a title-only header, one card with
the fields (`formStyles`: sentence-case labels, compact fields at 22.8rem, inline errors under the
field with `aria-invalid` and `aria-describedby`), a bottom action row separated by a top border
with Cancel and the one primary submit. No second Close at the top.

**Settings pages** (System settings, Delivery, Security, Keys & metadata). Security's section rail uses the
sidebar's item treatment (`currentItemStyles`): `--sidebar-hover-bg` on hover, the plate with the lamp for the section in view. Read-only cards in the
record pattern: label/value rows, one Edit per group, never a read view shaped like disabled
inputs, never two primary buttons in one region.

**Delivery** (`delivery-settings.ts`) is a settings page whose groups are secrets-bearing: one record card per channel (Email, SMS)
with its own Edit that opens that group as a page, and a danger card that removes the whole record. A password is
**write-only**: the record card shows a `Saved` / `Not set` chip, never a value, and the editor's password field is always
empty (`type="password"`, `autocomplete="new-password"`) with the rule under it: empty keeps the saved one, typing replaces
it, and a checkbox, only while one is saved, removes it (disabled while something is typed, because the typed value wins).
A list of name/value pairs (the SMS body) is rows of two inputs with an icon-only Remove (`aria-label` naming the row) and a
`+ Add entry` button, inside a `role="group"` labelled by its kicker; a bad row gets `aria-invalid` and `aria-describedby`,
and removing a row moves focus to the row that took its place, or to Add entry. `formStyles` styles `input[type="password"]`
like the other text fields. A save that replaces several groups reads the record without the read cache first (`fresh`) so a
stale copy never puts back what another admin changed.

## Component catalogue

| Component | Element | Use it for | Not for |
|---|---|---|---|
| `content-header` | `<content-header title description>` + `slot="actions"` | Every list and settings page: title, one-line description, the one primary action | Record pages (use the record header) |
| Record header | `<versola-record-header .crumbs .heading .recordId idLabel ?idAsTitle .meta>` + `slot="actions"` (the page's primary action, when the record is its own editor) | The top of a record page; copies the ID with `Copy <idLabel>`; `meta` holds chips; `idAsTitle` for a record named by its ID (the title is mono and the ID is not printed twice) | Pages with no ID |
| Record card | `<versola-record-card .heading .subheading ?editable ?editDisabled .editLabel .fixedLabel .body @edit>` | A group of a record's settings, with Edit or a Fixed lock | Forms (use `.card` with `formStyles`) |
| Record row | `<versola-record-row .label .fixed .value>` | A label/value line in a record card; `fixed` is the reason it cannot change; no label for an action row | Tables |
| Danger card | `<versola-danger-card heading text actionLabel .actionAriaLabel .disabledReason @action>` | The last card of a record page or panel: delete; `disabledReason` disables the button and says why (a default role) | Anything reversible |
| Side panel | `<versola-side-panel kind heading recordId idLabel .meta mode ?wide parentLabel subtitle @close @back @open-page>` + default slot (the groups or the editor, wrapped in `.record-compact`) + `slot="footer"` (the editor's Cancel / Save) | The record of a small entity next to its table, drawn as the login sheet (rounded free edge, `--shadow-sheet`, no line): `mode` is `view` (non-modal dialog, 560px), `edit` or `create` (modal: backdrop, focus trap, footer); `wide` (720px) when the body holds a picker; `overlay` (view mode) skips the page inset so the panel covers the page (a wide table); full width below 1024px, a full-screen sheet below 720px. Escape fires `close`; the heading takes focus when it opens | Clients, Resources, Users, Forms, Themes (a record page); confirmations (`confirmDestructiveAction`) |
| Data table | `<versola-data-table .columns .rows .rowKey .menuItems .menuLabel ?selectable .selectedKey @row-select>` + `focusRow(key)` | A section's list; card mode under 720px (explicit table roles survive the `display` change, each cell shows its column label); row menu with Open / Copy ID / Delete as a WAI-ARIA menu button: opens with the first item focused, arrows wrap, Home/End, Escape returns focus to the trigger, Tab and an outside click close, `aria-expanded` on the trigger (`tests/data-table.spec.ts`). `selectable` makes a click anywhere on a row (outside its menu) fire `row-select`; `selectedKey` draws that row selected (`aria-current`, `--row-selected`, a 3px `--lamp` mark); `focusRow` is where a closing panel returns focus | Editing in place; nested detail |
| Permission picker | `<versola-permission-picker .permissions .resources .value label @change>` | Choosing permissions (D7): one bordered group per category (the text before the first `:`), `Select all` per group, a filter field from four permissions, the endpoints popover per permission; no counts in the group headers or the host's title | A single choice (use a `select`) |
| Endpoint picker | `<versola-endpoint-picker .resources .value @change>` | A permission's endpoints (D8): add a resource, then its endpoints one by one, each a row with method badge, path and Remove; endpoint ids no resource carries any more are listed as detached | Anything that is not resource → endpoint |
| Localized value | `localizedValue(value, locales)`, `languagesChip`, `languagesCell`, `missingLocales` from `localized-value.ts` | A localized text as a record value (D10): the English value, plus a `Missing: ru` warning chip when an active locale has none (a count of languages says nothing); `languagesCell` is the list's Languages column, the language codes as chips or the Missing chip | Editing (use `versola-localized-text-editor`) |
| Typeahead select | `<versola-typeahead-select label placeholder emptyText .options .value @change>` | A filter with too many values for a row of pills (Permissions › Resource): the ARIA 1.2 combobox with list autocomplete (`role=combobox` field, `role=listbox` of the matches). Opens on focus, click or the down arrow; typing filters; arrows move, Home/End jump, Enter picks, the first Escape closes the list (the side panel does not close), Tab leaves; a clear button while a value is chosen. The screen keeps the `All` / `Unlinked` pills next to it | Fewer than about six values (use the filter bar) |
| Value chips | `valueChips(values, { max, empty, mono, extra })` from `value-chips.ts` | A list column that holds values (Roles › Permissions, Scopes › Claims, Permissions › Endpoints and Resources): up to two chips (`.chip.value`, mono for IDs and paths, cut with an ellipsis) and `+N` (`.chip.more`) whose `title` names the rest. A count alone never stands for values | A single value (print it) |
| Client picker | `<versola-client-picker label heading .clients .value @change>` | Choosing clients (D7: a resource's audience): a filter field from four clients, one bordered group headed by `heading` with `Select all` / `Clear all`, a checkbox per client with its name; ids the tenant no longer has stay listed so they can be unticked | One client (use a `select`) |
| Endpoints table | `<versola-resource-endpoints-table .endpoints .permissionsByEndpoint .resourceId>` | The endpoints of a resource inside its record card, read-only: method badge and path (breaking after `/`), `userinfo` tag, permissions joined by `or` and the `allow` rule, step-up (ACR, condition, `at most 5m` with the seconds in its title), the injections | Editing (the endpoints editor) |
| Break text | `breakPath(path)`, `breakHost(host)`, `breakAfter(value, chars)` from `break-text.ts` | A path or a host in a place that may wrap: a `<wbr>` after each `/` or `.` is the only place it breaks, never inside a word | IDs (they do not break at all) |
| Preview pane | `<versola-preview-pane heading .logicalWidth .logicalHeight ?busy ?stale>` + `slot="toolbar"`, an `<iframe>` in the default slot, `slot="note"` | The live preview of a record that is its own editor: sticky card, toolbar, the previewed page scaled to the room, a collapsible band below 900px, scrolls inside itself when taller than the window | A static picture |
| Theme thumb | `themeThumb(tokens, { small })` from `theme-thumb.ts` | A sketch of what a theme gives a login page (page, sheet, brand): the themes list's `small` one | The console's own colours |
| Tabs | `<versola-tabs label .tabs .value @tab-change>` + the selected tab's content in the default slot | The sections of one record page (User: Profile, Roles, Devices): a tablist above one tabpanel, manual activation, the selected tab in the URL | Filtering a table (the filter bar); a choice inside a form (segmented pills); a handful of settings groups (cards) |
| Segmented pills | `segmentedStyles`: `.ctrl-group`, `.ctrl-label`, `.seg-control`, `button.seg-btn[.seg-active]` | A choice of one (or several) among a few in a preview toolbar or a theme's controls; the active pill is ink-filled like the filter bar's | Filtering a table (the filter bar) |
| Filter bar | `<versola-filter-bar label .options .value @change>` | One-of filters above a table (no counts), as outlined pills; the active one is ink-filled with `--bg-page` text | Multi-select (use checkboxes) |
| Empty state | `<versola-empty-state heading text>` + one action in its slot | Nothing to list; nothing matches (no action) | Errors (use the error card) |
| Error card | `<versola-error-card heading .message @retry>` | A failed load with Retry | Validation |
| Loading cards | `<versola-loading-cards .count>` | While a list loads, same height as the rows that will replace it | Buttons (disable them instead) |
| Status icon | `statusIcon(name)` from `status-icon.ts` | Stroke icons for state and small actions (lock, check, x, shield, alert, info, dots, copy, refresh, link, search) | Emoji, text glyphs (`✎`, `▼`) |
| Theme switcher | `<versola-theme-switcher>` | The sidebar footer only | Anywhere else |
| Tenant selector | `<tenant-selector>` | The sidebar only | |
| Chips | `chipStyles`: `.chips`, `.chip`, `.chip.ok`, `.chip.warn`, `.chip.danger` | A kind or a state as a small outlined pill; the text carries the meaning (`danger`: an inactive role) | Interactive tags |
| Tags | `tagStyles`: `.tag-list`, `.tag`, `button.tag`, `.tag.quiet` | One value of a list in mono on the accent fill, as a pill (a scope, a permission, a tenant); a `button.tag` opens the record it names | States (use a chip) |
| Banners | `bannerStyles`: `.banner`, `.banner.ok`, `.warn`, `.info`, `.banner-text`, `.banner-title` | What a page or a panel says about the whole record, above its cards; an action button may sit on the right | Field errors |
| Editor boxes | `editorStyles`: `.editor-box` (h3, `.editor-sub`, fields), `.editor-error`, `.option-cards` / `.option-card[aria-pressed]` | The bordered groups of a panel editor or a wizard step; a choice between a few options as pressed cards (the tenant's security profile) | A list of records |
| Switch row | `toggleStyles`: `label.toggle-row` > `span.toggle` > `input[type=checkbox][role=switch]` + text, a `.hint` under it tied by `aria-describedby` | One on/off setting in a group editor (a role's Active). The input covers the track so it is the click and focus target; the ring sits on the track; disabled is a colour state | A choice between more than two options (option cards or a `select`); a list of flags (checkboxes) |
| Badges | `badgeStyles`: `.badge-success`, `.badge-warning`; `methodBadgeStyles` for HTTP methods | Filled state labels | |
| Buttons | `buttonStyles`: `.btn-primary`, `.btn-secondary`, `.btn-danger`, `.btn-danger-secondary`, `.btn-sm`, `.btn-lg` | Primary = graphite or ivory (`--btn-fill` / `--on-btn`), one per page; secondary = a light plate with the 1.5px `--border-input` line, ink line on hover; danger = solid red, only on confirmation | Icon-only actions (use `iconButtonStyles` with `aria-label`) |
| Cards | `cardStyles`: `.card`, `.card-header`, `.card-title` | Forms, banners, nested detail: `--card-fill` with the `--card-edge` rim and `--shadow-card`, `--radius-lg`; inside the side panel (`.record-compact`) flat with `--radius-inner` | Lists of records (use the table) |
| Record styles | `recordStyles` | Include in the host of record cards / rows / danger card (they render into light DOM); `.record-compact` around them is the panel's narrower grid (8rem label, the Fixed reason under the value) | |

`versola-record-card`, `versola-record-row` and `versola-danger-card` render into **light DOM**
on purpose: the body of a card is the screen's own markup (a flow chain, a list of URIs) and keeps
the screen's styles, and a test reads the whole card through its region
(`getByRole('region', { name })`). The host includes `recordStyles`, `buttonStyles` and
`cardStyles`. `versola-data-table` and `versola-record-header` render cells and meta through
properties inside their shadow root, so the styles a cell can rely on are the ones they ship
(`.row-link`, `.row-title`, `.row-id`, `.muted`, `.type-label`, `.icon`, chips).

`versola-side-panel` renders its own chrome in its shadow root and the screen's content through
slots, so the record cards inside it keep the host's `recordStyles`. A test reaches that content
from the host element, not from the dialog: `sidePanel(page, heading)` in `tests/fixtures.ts`
(the slotted nodes are DOM children of the host; the accessibility tree still places them inside
the dialog), and `sidePanelDialog` for the dialog's own ARIA state and box.

Naming: elements are `versola-<name>` (the older `content-header`, `tenant-selector` stay).
Shared styles are exported from `src/styles/components.ts`; a style used by two screens moves
there, a style used by one stays in the screen.

## States

Every screen shows, and a spec covers: empty (empty state), loading (loading cards, no layout
jump), error (error card with Retry), disabled (`.btn:disabled` is a colour state:
`--surface-inset` fill, `--text-muted` text, never opacity), hover (border or text colour),
focus (`--focus-ring` outline), validation (inline, per field, `--danger` border,
`aria-invalid`), success (banner `.banner.ok` or `--success-text` line), a very long unbroken
string (`overflow-wrap: anywhere` on values, `word-break: break-all` on IDs), a one-character
value, many items (the table scrolls inside its card, the page never scrolls sideways). A pending
submit disables its button; one click or Enter sends one request.

## Accessibility rules

WCAG 2.2 AA. Text 4.5:1 (3:1 for 18pt / 14pt bold); control boundaries, icons and focus
indicators 3:1 (`design:contrast` proves the tokens; `tests/accessibility.spec.ts` proves the
screens). Targets at least 24×24 CSS px (`iconButtonStyles` enforce it; nav items are 44px in the
mobile drawer). Focus always visible, and always the same thing: **every focus indicator is a
2px `outline` in `--focus-ring`** (`outline-offset` 2px around a control and around a field,
-2px inside a nav or menu item). A field also lifts to `--surface` with an ink border, and a halo
(`box-shadow`) may be added on top of the outline, but never replaces it: `--accent-border` is
2.3:1 on the surfaces, below the 3:1 a focus indicator needs. `outline: none` appears only where
a wrapper draws the ring for the element inside it (`code-editor`, `cel-editor`) and on the
focus flash of `.main-content` after the drawer closes (`admin-app.ts`), which uses `--accent`
and falls back to an outline under `prefers-reduced-motion`. Native elements first: a nav item is
a `<button>`, a list is a `<table>`, a popover is a listbox or a menu with the ARIA pattern the
login forms use (see the row menu below). Every input
has a label; icon-only buttons have `aria-label` and `title`; errors are tied to their field.
Dialogs trap focus, close on Escape and return focus: the confirm dialog, and the side panel in
its modal modes (view mode is a non-modal dialog, so the list stays reachable; Escape still
closes it and returns focus to the row). Motion respects `prefers-reduced-motion`.

## How to render and verify a screen

1. Playwright renders the console with a mocked API (`tests/mocks.ts`), no backend. Write a
   throwaway spec in `tests/` that calls `loadAdminApp(page, { path, state })`, sets the viewport,
   sets the theme with `page.addInitScript(v => localStorage.setItem('versola-theme', v), 'dark')`
   (or `page.emulateMedia({ colorScheme })` for Auto) and `page.screenshot({ path })`; a record
   opens straight from the URL (`&id=`, `&edit=`, `&new=1`, `&layout=page`). Run it with
   `npx playwright test <file> --output=/tmp/pw-out` so `test-results/` is not wiped. Delete the
   spec before committing.
2. Shoot 1440 and 1024 in both themes, and 375 for list screens (card mode) and for a panel (the
   sheet). Open the PNGs and
   check them against `.claude/rules/frontend.md` (overlap, clipping, no sideways scroll,
   alignment, layering); fix before showing.
3. `npm run type-check`, `npm run test:unit`, `npm run design:contrast`, `npx playwright test`
   (one run at a time; it owns port 4173).
4. A screen the public docs show needs its screenshots retaken with the generator below and a
   `versola-website` PR (`.claude/rules/documentation.md`).

## Docs screenshots

The images in the public documentation (`versola-website`, `public/img/docs/`) are generated, never
taken by hand, so a changed screen cannot leave a stale picture behind.

- `tests/docs-screenshots.manifest.ts` is the contract: one entry per image a docs page references,
  with the console path, the mock state (`tests/mocks.ts`, `example.com` data), the actions that
  reach the state, and the kind: `frame` (the 1440×900 viewport; `fullPage` grows it to the document
  while a screen is still taller than one frame), `crop` (one card, located by its anchor id or
  region name, with 16px padding) or `login` (a login form through `tests/form-harness.ts`). Every
  entry yields a pair, dark `name.png` and light `name-light.png`, under
  `test-results/docs-screenshots/{console,entities,login}/`.
- `npm run docs:screenshots` runs `tests/docs-screenshots.spec.ts` (the `docs` Playwright project,
  whose artifacts live apart so a partial re-run keeps the pairs it does not retake), which iterates
  the manifest in both themes. It is not an assertion suite; a failing scene means the recipe no
  longer matches the screen, so fix the entry, not the test. Playwright empties `test-results/` when
  the `console` project runs, so generate and sync in one sitting.
- `npm run docs:screenshots:sync -- <website-checkout>` copies the output into
  `public/img/docs/` and fails listing (a) images a page references that the manifest lacks, (b)
  manifest entries no page references and (c) files in the website folder nobody references; (c) is
  reported only, `--prune` deletes them, `--dry-run` reports without copying.
- A new or renamed screen: add or rename the manifest entry and the `Screenshot` in the EN page
  and its RU twin in the same docs PR; the sync check turns red until both agree. A card that is
  documented on its own gets a `crop` entry named `<screen>-<card>`.

## Partner-edge screenshots

The review screens of the partner work (#963) have their own Playwright project, `partner-edge`
(`tests/partner-edge-screenshots.spec.ts`, artifacts in `test-results/partner-edge-artifacts`), kept apart from
`console` so a normal run never rewrites them. It runs both consoles on fixed data and a fixed clock
(`PARTNER_NOW` in `tests/partners-fixtures.ts`, installed with `page.clock.install`), so the dates in the
pictures never move. `PARTNER_EDGE_SHOTS=operator|partner` shoots one half. Run it with
`npx playwright test --project partner-edge` and read the PNGs; it asserts nothing, a failing shot means
the recipe no longer matches the screen. The partner console's own mock backend
(`src/partner/mock-backend.ts`, answering `/partner/api/*`) and seed (`src/partner/seed.ts`, Pilot Pay) are
shared by the specs and by `partner.html` in `npm run dev`; the operator demo seed (`src/demo/seed.ts`) has
the same partner as `pilot-pay`.

**Consent preview: why it is not shared yet.** The partner console draws its consent preview as a static sketch.
`client-consent-preview` needs four things the partner API does not serve (`edge/open-api/partner-api.yaml` has no
route for any of them): the active consent form's compiled bundle, the consent scenario of the preview catalogue, the
client's theme tokens and CSS, and central's composition of that CSS (`POST /configuration/themes/css`, an admin API
call). Extracting the pure rendering into a shared component would give the partner console nothing to feed it. It
becomes possible when the edge serves one read-only route for it (for example the rendered `srcdoc` of a client's
consent screen, composed by central from the client's own theme), which is a decision for the owner and for #564.
Until then the sketch stays, and the operator's approvals queue shows the real form.
