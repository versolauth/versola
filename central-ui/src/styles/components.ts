import { css } from 'lit';

export const buttonStyles = css`
  .btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 0.5rem;
    padding: 0.625rem 1.25rem;
    font-family: var(--font-family);
    font-size: var(--text-base);
    font-weight: 700;
    line-height: 1.5;
    border: 1.5px solid transparent;
    border-radius: var(--radius-md);
    cursor: pointer;
    /* Only the hover lift animates: a colour transition would show a
       half-way colour the moment a button is enabled (axe scans it). */
    transition: transform var(--transition-fast);
    text-decoration: none;
    white-space: nowrap;
  }

  .btn:focus-visible {
    outline: 2px solid var(--focus-ring);
    outline-offset: 2px;
  }

  /* The primary button is ink (inverse in dark), as on the site and in the
     login forms; the brand colour is the accent, not the button. */
  .btn-primary {
    background: var(--btn-fill) border-box var(--btn);
    color: var(--on-btn);
    box-shadow: var(--btn-shadow);
  }

  .btn-primary:not(:disabled):hover {
    background: var(--btn-fill-hover) border-box var(--btn-hover);
    transform: translateY(-1px);
  }

  /* The secondary button is a light plate on the input line; hover turns the
     line to ink. */
  .btn-secondary {
    background: var(--btn-secondary-fill) border-box;
    color: var(--text-primary);
    border-color: var(--border-input);
  }

  .btn-secondary:not(:disabled):hover {
    border-color: var(--text-primary);
  }

  .btn-danger {
    background: var(--danger);
    color: var(--on-danger);
    border-color: var(--danger);
  }

  .btn-danger:not(:disabled):hover {
    opacity: 0.9;
  }

  .btn-danger-secondary {
    background: var(--danger-subtle);
    color: var(--danger-text);
    border-color: var(--danger-border);
  }

  .btn-danger-secondary:not(:disabled):hover {
    background: var(--danger-subtle);
    border-color: var(--danger);
    color: var(--danger-text);
  }

  /* Disabled is a colour state, not a faded copy of the enabled button: a
     half-transparent fill fails the text contrast the button otherwise has
     (axe flags it), and reads as a rendering glitch next to a solid one. */
  .btn:disabled,
  .btn-primary:disabled,
  .btn-secondary:disabled,
  .btn-danger:disabled,
  .btn-danger-secondary:disabled {
    background: var(--surface-inset);
    color: var(--text-muted);
    border: 1.5px solid var(--border-default);
    box-shadow: none;
    cursor: not-allowed;
    transform: none;
  }

  .btn-sm {
    padding: 0.3125rem 0.75rem;
    font-size: var(--text-sm);
  }

  .btn-lg {
    padding: 0.75rem 1.5rem;
    font-size: var(--text-lg);
  }
`;

export const badgeStyles = css`
  .badge {
    display: inline-block;
    padding: 0.25rem 0.625rem;
    border-radius: var(--radius-pill);
    font-size: var(--text-xs);
    font-weight: 600;
  }

  .badge-warning {
    background: var(--warning-subtle);
    color: var(--warning-text);
  }

  .badge-success {
    background: var(--success-subtle);
    color: var(--success-text);
  }
`;

/** A chip: a small outlined label for a state or a kind (`Web app`, `FAPI 2.0`, `Partner`).
 *  `ok` and `warn` colour the outline; the text carries the meaning. */
export const chipStyles = css`
  .chips {
    display: flex;
    gap: 0.5rem;
    flex-wrap: wrap;
    align-items: center;
  }

  .chip {
    display: inline-flex;
    align-items: center;
    gap: 0.375rem;
    padding: 0.25rem 0.625rem;
    border-radius: var(--radius-pill);
    border: 1px solid var(--border-default);
    font-size: var(--text-xs);
    font-weight: 600;
    color: var(--text-primary);
    white-space: nowrap;
  }

  .chip .icon,
  .chip .status-icon {
    flex: none;
  }

  .chip.ok {
    border-color: var(--success);
  }

  .chip.ok .icon,
  .chip.ok .status-icon {
    color: var(--success);
  }

  .chip.warn {
    border-color: var(--warning);
  }

  .chip.danger {
    border-color: var(--danger);
  }

  /* A value in a chip (a permission ID, a claim, a resource): mono, cut with an ellipsis when
     it is long (.mono for IDs and paths). .chip.more is the "+N" that stands for the values not drawn. */
  .chip.value {
    display: inline-block;
    max-width: 14rem;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .chip.value.mono {
    font-family: var(--font-mono);
    font-weight: 400;
  }

  .chip.more {
    color: var(--text-secondary);
  }
`;

/** A tag: a small filled mono label for one value of a list (a scope, a permission, a tenant).
 *  `.tag-list` lays several out with wrapping; a `button.tag` is a tag that opens something. */
export const tagStyles = css`
  .tag-list {
    display: flex;
    flex-wrap: wrap;
    gap: 0.375rem;
  }

  .tag {
    display: inline-flex;
    align-items: center;
    padding: 0.125rem 0.625rem;
    border: 1px solid var(--accent-border);
    border-radius: var(--radius-pill);
    background: var(--accent-subtle);
    color: var(--accent-text);
    font-family: var(--font-mono);
    font-size: var(--text-xs);
    overflow-wrap: anywhere;
  }

  button.tag {
    cursor: pointer;
    font: inherit;
    font-family: var(--font-mono);
    font-size: var(--text-xs);
  }

  button.tag:hover {
    border-color: var(--accent);
    text-decoration: underline;
  }

  button.tag:focus-visible {
    outline: 2px solid var(--focus-ring);
    outline-offset: 2px;
  }

  .tag.quiet {
    background: var(--surface-inset);
    color: var(--text-secondary);
    border-color: var(--border-default);
  }
`;

/** A banner above a record's cards: what the page can say about the whole record. `ok`, `warn`
 *  and `info` colour it; a link inside is underlined because `--info` is the accent hue. */
export const bannerStyles = css`
  .banner {
    display: flex;
    flex-wrap: wrap;
    gap: var(--spacing-sm) var(--spacing-md);
    align-items: center;
    justify-content: space-between;
    border: 1px solid var(--border-default);
    border-radius: var(--radius-inner);
    padding: var(--spacing-md) var(--spacing-lg);
    margin-bottom: var(--spacing-lg);
    background: var(--surface);
    color: var(--text-primary);
    font-size: var(--text-base);
  }

  .banner-text {
    flex: 1 1 16rem;
    min-width: 0;
  }

  .banner-title {
    display: flex;
    gap: 0.5rem;
    align-items: center;
    font-weight: 600;
  }

  /* The icon keeps its size when the title wraps. */
  .banner-title .status-icon {
    flex: none;
  }

  .banner-title + div,
  .banner p {
    margin: 0.25rem 0 0;
    font-size: var(--text-sm);
    color: var(--text-secondary);
  }

  .banner.ok {
    border-color: var(--success);
    background: var(--success-subtle);
  }

  .banner.ok .banner-title .status-icon {
    color: var(--success);
  }

  .banner.warn {
    border-color: var(--warning);
    background: var(--warning-subtle);
  }

  .banner.warn .banner-title .status-icon {
    color: var(--warning);
  }

  .banner.info {
    border-color: var(--info-border);
    background: var(--info-subtle);
  }

  .banner a {
    text-decoration: underline;
  }

  .banner code,
  .banner .mono {
    font-family: var(--font-mono);
    font-size: var(--text-sm);
    overflow-wrap: anywhere;
  }
`;

/** The bordered box a panel editor or a wizard step groups its fields in: a title, a one-line
 *  subtitle and the fields. Include with `formStyles`. */
export const editorStyles = css`
  .editor-box {
    border: 1px solid var(--border-default);
    border-radius: var(--radius-inner);
    background: var(--surface);
    padding: var(--spacing-md) var(--spacing-lg);
    margin-bottom: var(--spacing-md);
  }

  .editor-box h3 {
    margin: 0 0 0.125rem;
    font-size: var(--text-base);
    font-weight: 600;
    color: var(--text-primary);
  }

  .editor-box .editor-sub {
    margin: 0 0 var(--spacing-md);
    font-size: var(--text-sm);
    color: var(--text-secondary);
  }

  .editor-box .form-group:last-child {
    margin-bottom: 0;
  }

  /* A group that is rarely changed starts folded: the title, and beside it what is set. */
  details.fold > summary {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    gap: 0.125rem 0.75rem;
    min-height: 1.5rem;
    cursor: pointer;
    list-style: none;
    border-radius: var(--radius-sm);
  }

  details.fold > summary::-webkit-details-marker {
    display: none;
  }

  details.fold > summary::before {
    content: '';
    flex: none;
    align-self: center;
    width: 0.4rem;
    height: 0.4rem;
    border-right: 2px solid var(--text-secondary);
    border-bottom: 2px solid var(--text-secondary);
    transform: rotate(-45deg);
    transition: transform var(--transition-fast);
  }

  details.fold[open] > summary::before {
    transform: rotate(45deg);
  }

  details.fold > summary:focus-visible {
    outline: 2px solid var(--focus-ring);
    outline-offset: 2px;
  }

  details.fold > summary h3 {
    margin: 0;
  }

  details.fold > summary .fold-hint {
    font-size: var(--text-sm);
    color: var(--text-secondary);
    overflow-wrap: anywhere;
  }

  details.fold[open] > summary {
    margin-bottom: var(--spacing-sm);
  }

  .editor-error {
    margin: 0 0 var(--spacing-md);
    padding: 0.75rem var(--spacing-md);
    border: 1px solid var(--danger);
    border-radius: var(--radius-inner);
    background: var(--danger-subtle);
    color: var(--danger-text);
    font-size: var(--text-sm);
  }

  /* A choice between a few options, each a bordered card that is pressed when chosen. */
  .option-cards {
    display: grid;
    gap: var(--spacing-sm);
  }

  .option-card {
    display: block;
    width: 100%;
    text-align: left;
    padding: 0.75rem var(--spacing-md);
    border: 1.5px solid var(--border-input);
    border-radius: var(--radius-md);
    background: var(--field);
    color: var(--text-primary);
    font: inherit;
    cursor: pointer;
  }

  .option-card:hover {
    border-color: var(--text-primary);
  }

  .option-card:focus-visible {
    outline: 2px solid var(--focus-ring);
    outline-offset: 2px;
  }

  .option-card[aria-pressed='true'] {
    border-color: var(--accent);
    background: var(--accent-subtle);
    box-shadow: inset 0 0 0 1px var(--accent);
  }

  .option-card-title {
    display: flex;
    gap: 0.5rem;
    align-items: center;
    font-weight: 600;
  }

  .option-card-text {
    margin-top: 0.25rem;
    font-size: var(--text-sm);
    color: var(--text-secondary);
  }

  .option-card-fixed {
    display: inline-flex;
    gap: 0.375rem;
    align-items: center;
    margin-top: 0.5rem;
    font-size: var(--text-xs);
    color: var(--text-secondary);
  }
`;

/** A switch row in a group editor: `.toggle-row` is the label (switch, text), `.toggle` the
 *  switch drawn around a visually hidden checkbox (`role="switch"`). The track is
 *  `--toggle-track-off` / `--accent`, the knob `--toggle-knob-off` / `--on-accent`; the focus ring
 *  sits on the track because the input itself is invisible. Disabled is a colour state, no
 *  opacity. */
export const toggleStyles = css`
  .toggle-row {
    display: flex;
    gap: 0.625rem;
    align-items: center;
    width: fit-content;
    font-size: var(--text-base);
    color: var(--text-primary);
    cursor: pointer;
    text-transform: none;
    letter-spacing: 0;
    font-weight: 400;
    margin: 0;
  }

  .toggle-row:has(input:disabled) {
    cursor: default;
    color: var(--text-muted);
  }

  .toggle {
    position: relative;
    display: inline-block;
    width: 34px;
    height: 18px;
    flex: none;
    border-radius: 9999px;
  }

  /* The input covers the track (invisible, not sized away): it is what gets clicked and focused. */
  .toggle input {
    opacity: 0;
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    margin: 0;
    cursor: inherit;
    z-index: 1;
  }

  .toggle::before {
    content: '';
    position: absolute;
    inset: 0;
    background: var(--toggle-track-off);
    border: 1px solid var(--border-default);
    border-radius: 9999px;
    transition: background var(--transition-fast), border-color var(--transition-fast);
  }

  .toggle:has(input:checked)::before {
    background: var(--accent);
    border-color: var(--accent);
  }

  .toggle:has(input:disabled)::before {
    background: var(--surface-inset);
    border-color: var(--border-strong);
  }

  .toggle::after {
    content: '';
    position: absolute;
    top: 2px;
    left: 2px;
    width: 14px;
    height: 14px;
    background: var(--toggle-knob-off);
    border-radius: 50%;
    transition: transform var(--transition-fast), background var(--transition-fast);
  }

  .toggle:has(input:checked)::after {
    transform: translateX(16px);
    background: var(--on-accent);
  }

  .toggle:has(input:disabled)::after {
    background: var(--text-muted);
  }

  .toggle:has(input:focus-visible) {
    outline: 2px solid var(--focus-ring);
    outline-offset: 2px;
  }
`;

/** Text styles for an icon-only control (the row menu, copy) that must stay a 24px target. */
export const iconButtonStyles = css`
  .icon-button {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 1.5rem;
    min-height: 1.5rem;
    padding: 0.25rem;
    border: 0;
    border-radius: var(--radius-sm);
    background: none;
    color: var(--text-secondary);
    cursor: pointer;
    line-height: 1;
    transition: color var(--transition-fast);
  }

  .icon-button:hover {
    color: var(--accent);
  }

  .icon-button:focus-visible {
    outline: 2px solid var(--focus-ring);
    outline-offset: 2px;
  }
`;

/** A record page's cards (`versola-record-card`, `versola-record-row`, `versola-danger-card`).
 *  Those elements render into light DOM, so the screen that uses them includes this block
 *  (with buttonStyles and cardStyles) in its own styles. */
export const recordStyles = css`
  versola-record-card,
  versola-danger-card {
    display: block;
    margin-bottom: var(--spacing-md);
  }

  .record-card {
    padding: 0;
  }

  .record-card-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: var(--spacing-md);
    padding: var(--spacing-md) var(--spacing-lg);
    border-bottom: 1px solid var(--line-row);
    /* The card's radius less its one-pixel rim. */
    border-radius: 19px 19px 0 0;
    background: var(--card-head);
  }

  .record-card-head:last-child {
    border-bottom: 0;
    border-radius: 19px;
  }

  .record-card-head h2 {
    margin: 0;
    font-size: var(--text-lg);
    font-weight: 700;
    color: var(--text-primary);
  }

  .record-card-sub {
    font-size: var(--text-sm);
    color: var(--text-secondary);
    margin-top: 0.125rem;
  }

  .record-fixed {
    display: inline-flex;
    gap: 0.375rem;
    align-items: center;
    color: var(--text-secondary);
    font-size: var(--text-xs);
    white-space: nowrap;
  }

  .record-row {
    display: grid;
    grid-template-columns: 12rem minmax(0, 1fr) auto;
    gap: 0.25rem var(--spacing-lg);
    padding: 0.75rem var(--spacing-lg);
    border-bottom: 1px solid var(--border-subtle);
    align-items: baseline;
    font-size: var(--text-base);
  }

  .record-card > :last-child > .record-row,
  .record-card > .record-row:last-child {
    border-bottom: 0;
  }

  .record-label {
    color: var(--text-secondary);
  }

  .record-value {
    color: var(--text-primary);
    font-variant-numeric: tabular-nums;
    overflow-wrap: anywhere;
  }

  .danger-card {
    border-color: var(--danger);
  }

  .danger-card .record-card-head {
    border-bottom: 0;
  }

  .danger-card h2 {
    color: var(--danger);
  }

  .btn-delete {
    color: var(--danger-text);
    border-color: var(--danger);
  }

  .danger-reason {
    color: var(--text-primary);
    margin-top: 0.375rem;
  }

  .btn-delete:not(:disabled):hover {
    background: var(--danger-subtle);
    border-color: var(--danger);
    color: var(--danger-text);
  }

  /* Inside the side panel the cards sit at 560px: a narrower label column, the Fixed reason
     under the value, and tighter padding. The panel's host wraps its cards in .record-compact. */
  /* The panel is itself a sheet: its cards sit flat, with the inner radius. */
  .record-compact .card {
    box-shadow: none;
    border-radius: var(--radius-inner);
  }

  .record-compact .record-card-head {
    padding: 0.75rem var(--spacing-md);
    border-radius: 15px 15px 0 0;
  }

  .record-compact .record-card-head:last-child {
    border-radius: 15px;
  }

  .record-compact .record-card-head h2 {
    font-size: var(--text-base);
  }

  .record-compact .record-row {
    grid-template-columns: 8rem minmax(0, 1fr);
    gap: 0.25rem var(--spacing-md);
    padding: 0.625rem var(--spacing-md);
  }

  .record-compact .record-row > .record-fixed {
    grid-column: 2;
    white-space: normal;
  }

  .record-compact .record-row > div:empty:not(.record-label) {
    display: none;
  }

  @media (max-width: 720px) {
    .record-row,
    .record-compact .record-row {
      grid-template-columns: 1fr;
    }

    .record-compact .record-row > .record-fixed {
      grid-column: 1;
    }
  }
`;

export const cardStyles = css`
  /* Porcelain in light, obsidian in dark: the fill is the body, and the rim is the second
     background layer showing through a transparent border, so it can be a gradient. */
  .card {
    border: 1px solid transparent;
    background: var(--card-fill) padding-box, var(--card-edge) border-box;
    border-radius: var(--radius-lg);
    padding: var(--spacing-xl);
    box-shadow: var(--shadow-card);
    transition: border-color var(--transition-base);
  }

  .card-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: var(--spacing-lg);
    padding-bottom: var(--spacing-md);
    border-bottom: 1px solid var(--border-default);
  }

  .card-title {
    font-size: var(--text-2xl);
    font-weight: 700;
    color: var(--text-primary);
    margin: 0;
  }

  .card-body {
    color: var(--text-secondary);
  }
`;

/** A table in a card: the header is a milled band, an etched line parts the rows, and the light of a hovered or current row is
 *  painted on the row, never on its cells: between the phone cards and the full width a row is a grid whose cells are
 *  separate tiles. Include after the component's own styles. */
export const rowStyles = css`
  thead tr {
    background: var(--card-head);
  }

  thead th {
    font-size: var(--text-sm);
    font-weight: 500;
    color: var(--text-secondary);
  }

  thead th,
  tbody td {
    border-color: var(--line-row);
  }

  td {
    font-variant-numeric: tabular-nums;
  }

  tbody tr {
    --row-etch: linear-gradient(var(--etch), var(--etch)) 0 0 / 100% 1px no-repeat;
    background: var(--row-etch);
  }

  tbody tr:hover {
    background: var(--row-etch), var(--row-hover);
  }

  tbody tr[aria-current='true'],
  tbody tr[aria-current='true']:hover,
  tbody tr[aria-selected='true'],
  tbody tr[aria-selected='true']:hover {
    background: linear-gradient(90deg, var(--lamp) 3px, transparent 3px), var(--row-selected);
  }
`;

export const tableStyles = css`
  .table-container {
    overflow-x: auto;
    border: 1px solid var(--border-default);
    border-radius: var(--radius-lg);
  }

  table {
    width: 100%;
    border-collapse: collapse;
    font-size: var(--text-base);
  }

  thead {
    border-bottom: 1px solid var(--border-default);
  }

  th {
    padding: 0.875rem 1rem;
    text-align: left;
    font-weight: 500;
    color: var(--text-secondary);
    font-size: var(--text-sm);
  }

  td {
    padding: 1rem;
    border-top: 1px solid var(--border-default);
    color: var(--text-primary);
  }

  tbody tr {
    transition: background-color var(--transition-fast);
  }

  tbody tr:hover {
    background: var(--accent-subtle);
  }

  .table-actions {
    display: flex;
    gap: 0.75rem;
    justify-content: flex-end;
    align-items: center;
  }

  .icon-action {
    background: none;
    border: none;
    padding: 0;
    cursor: pointer;
    color: var(--text-secondary);
    font-size: var(--text-xl);
    transition: all var(--transition-fast);
    line-height: 1;
  }

  .icon-action:hover {
    color: var(--accent);
    transform: scale(1.15);
  }

  .icon-action.danger:hover {
    color: var(--danger);
  }
`;

export const iconActionStyles = css`
  .icon-action {
    background: none;
    border: none;
    padding: 0;
    cursor: pointer;
    color: var(--text-secondary);
    font-size: var(--text-xl);
    transition: all var(--transition-fast);
    line-height: 1;
  }

  .icon-action:hover {
    color: var(--accent);
    transform: scale(1.15);
  }

  .icon-action.danger:hover {
    color: var(--danger);
  }
`;

export const formStyles = css`
  .title-stack {
    display: grid;
    gap: 0.375rem;
    min-width: 0;
  }

  /* Keeps the mobile drawer toggle grouped with a form's title.
     .form-header rows are justify-content: space-between, so without this
     wrapper the toggle and the title would be pushed to opposite ends.
     The toggle is display:none above the breakpoint, which collapses this
     back to a plain title on desktop. */
  .form-header-lead {
    display: flex;
    align-items: center;
    gap: var(--spacing-md);
    min-width: 0;
  }

  .compact-input {
    display: block;
    width: 100%;
    max-width: min(100%, var(--compact-field-max-width, 22.8rem));
    box-sizing: border-box;
  }

  .entity-id-meta {
    display: block;
    max-width: min(100%, 32rem);
    color: var(--accent);
    font-family: var(--font-mono);
    font-size: var(--text-md);
    font-weight: 500;
    line-height: 1.4;
    overflow-wrap: anywhere;
  }

  .inline-action-field {
    min-width: 0;
  }

  .inline-action-row {
    display: flex;
    align-items: flex-start;
    gap: 0.5rem;
    width: 100%;
    max-width: min(100%, calc(var(--compact-field-max-width, 22.8rem) + var(--inline-action-button-width, 5.25rem) + 0.5rem));
  }

  .inline-action-row > input,
  .inline-action-row > select,
  .inline-action-row > .inline-action-field {
    flex: 0 0 min(100%, var(--compact-field-max-width, 22.8rem));
    width: min(100%, var(--compact-field-max-width, 22.8rem));
    max-width: min(100%, var(--compact-field-max-width, 22.8rem));
    min-width: 0;
    box-sizing: border-box;
  }

  .inline-action-button {
    flex: 0 0 var(--inline-action-button-width, 5.25rem);
    width: var(--inline-action-button-width, 5.25rem);
    min-width: var(--inline-action-button-width, 5.25rem);
  }

  .form-group {
    margin-bottom: var(--spacing-lg);
  }

  /* A label is set in sentence case, one step smaller than the field. */
  label {
    display: block;
    margin-bottom: var(--spacing-sm);
    font-size: var(--text-sm);
    font-weight: 500;
    color: var(--text-secondary);
  }

  input[type="text"],
  input[type="email"],
  input[type="search"],
  input[type="url"],
  input[type="number"],
  input[type="password"],
  textarea,
  select {
    width: 100%;
    padding: 0.6875rem 1rem;
    background: var(--field);
    border: 1.5px solid var(--border-input);
    border-radius: var(--radius-md);
    color: var(--text-primary);
    font-family: var(--font-family);
    font-size: var(--text-base);
    transition: border-color var(--transition-fast), background-color var(--transition-fast);
  }

  input[type="text"]:hover,
  input[type="email"]:hover,
  input[type="search"]:hover,
  input[type="url"]:hover,
  input[type="number"]:hover,
  input[type="password"]:hover,
  textarea:hover,
  select:hover {
    background-color: var(--field-hover);
  }

  input::placeholder,
  textarea::placeholder {
    color: var(--text-muted);
    opacity: 1;
  }

  /* A search field is a pill, as on the site. */
  input[type="search"] {
    -webkit-appearance: none;
    appearance: none;
    border-radius: var(--radius-pill);
  }

  select {
    -webkit-appearance: none;
    appearance: none;
    padding-right: 2.75rem;
    /* The chevron is an image, so its colour cannot be a var() inside the data
       URL: --select-chevron carries a themed copy of it (index.html). */
    background-image: var(--select-chevron);
    background-position: calc(100% - 1rem) 50%;
    background-size: 0.625rem 0.375rem;
    background-repeat: no-repeat;
  }

  /* The focus indicator is always the 2px --focus-ring outline (3:1 on every
     surface, design-system/contrast.mjs); the field also lifts to the surface
     with an ink border, as the login forms' fields do. */
  input:focus,
  textarea:focus,
  select:focus {
    outline: 2px solid var(--focus-ring);
    outline-offset: 2px;
    background-color: var(--surface);
    border-color: var(--text-primary);
  }

  textarea {
    resize: vertical;
    min-height: 100px;
  }

  input.input-error,
  textarea.input-error,
  select.input-error {
    border-color: var(--danger);
  }

  input.input-error:focus,
  textarea.input-error:focus,
  select.input-error:focus {
    border-color: var(--danger);
  }

  .error-message {
    margin-top: var(--spacing-xs);
    font-size: var(--text-sm);
    color: var(--danger);
  }

  .hint {
    margin-top: var(--spacing-xs);
    font-size: var(--text-sm);
    color: var(--text-secondary);
  }

  @media (max-width: 720px) {
    .inline-action-row {
      flex-direction: column;
      max-width: min(100%, var(--compact-field-max-width, 22.8rem));
    }

    .inline-action-row > input,
    .inline-action-row > select,
    .inline-action-row > .inline-action-field,
    .inline-action-button {
      flex: 1 1 auto;
      width: 100%;
      max-width: min(100%, var(--compact-field-max-width, 22.8rem));
      min-width: 0;
    }
  }
`;

/** Endpoint method badge + path, as shown in permission and resource cards. */
export const methodBadgeStyles = css`
  /* Previously declared inline in permissions-list, permission-form and
     resources-list, none of which set a size — so paths rendered at the
     browser's default 16px while the rest of the UI sits at 0.875rem. The
     oversized text pushed long request paths onto a
     second line and shoved the row's remove button down with it. */
  .endpoint-path {
    font-family: var(--font-mono, monospace);
    font-size: var(--text-sm);
    color: var(--text-primary);
    word-break: break-all;
  }

  .method-badge {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 4.25rem;
    padding: 0.3rem 0.65rem;
    border-radius: var(--radius-pill);
    border: 1px solid transparent;
    font-size: var(--text-xs);
    font-weight: 700;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    font-family: var(--font-mono);
  }

  /* The badge inside a row or a table cell: no minimum width, tighter. */
  .method-badge.compact {
    min-width: 0;
    padding: 0.125rem 0.5rem;
  }

  .method-get {
    color: var(--success-text);
    background: var(--success-subtle);
    border-color: var(--success-border);
  }

  .method-post {
    color: var(--accent-text);
    background: var(--accent-subtle);
    border-color: var(--accent-border);
  }

  .method-put {
    color: var(--accent-text);
    background: var(--accent-subtle);
    border-color: var(--accent-border);
  }

  .method-patch {
    color: var(--warning-text);
    background: var(--warning-subtle);
    border-color: var(--warning-border);
  }

  .method-delete {
    color: var(--danger-text);
    background: var(--danger-subtle);
    border-color: var(--danger-border);
  }

  .method-unknown {
    color: var(--text-secondary);
    background: var(--surface-inset);
    border-color: var(--border-default);
  }
`;


/** A labelled group of pills where one (or several) are on, in a preview's toolbar and in a theme's
 *  controls: `.ctrl-group` > `.ctrl-label` + `.seg-control` > `button.seg-btn[.seg-active]`. The
 *  active pill is ink-filled like the filter bar's. A `<select>` in the group keeps the field look. */
export const segmentedStyles = css`
  .ctrl-group {
    display: inline-flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--spacing-sm);
  }

  .ctrl-label {
    font-size: var(--text-sm);
    font-weight: 500;
    color: var(--text-secondary);
  }

  .seg-control {
    display: inline-flex;
    flex-wrap: wrap;
    gap: 0.375rem;
  }

  .seg-btn {
    min-height: 1.75rem;
    padding: 0 0.75rem;
    border: 1.5px solid var(--border-input);
    border-radius: var(--radius-pill);
    background: transparent;
    color: var(--text-primary);
    font: inherit;
    font-size: var(--text-sm);
    font-weight: 600;
    cursor: pointer;
    white-space: nowrap;
  }

  .seg-btn:hover:not(:disabled):not(.seg-active) {
    border-color: var(--text-primary);
  }

  .seg-btn:focus-visible {
    outline: 2px solid var(--focus-ring);
    outline-offset: 2px;
  }

  .seg-btn.seg-active {
    background: var(--text-primary);
    border-color: var(--text-primary);
    color: var(--bg-page);
  }

  .seg-btn:disabled {
    color: var(--text-muted);
    border-color: var(--border-default);
    cursor: default;
  }
`;

/** The shell of a stepped create flow in a console that is not the operator's client form: the step list, the step heading, the
 *  form with an optional aside, the plan of fixed rules, the review groups and the segmented choice. `partner-wizard.ts` (operator)
 *  and `partner-client-wizard.ts` (partner console) share it; `client-form.ts` keeps its own, which has diverged. The aside's width
 *  is `--wizard-aside-width` (24rem). */
export const wizardStyles = css`
  .wizard-steps { display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap; padding-bottom: var(--spacing-lg); margin-bottom: var(--spacing-lg); border-bottom: 1px solid var(--border-default); }
  .wizard-step { display: inline-flex; align-items: center; gap: 0.4rem; font-size: var(--text-sm); color: var(--text-secondary); }
  .wizard-step.active { color: var(--text-primary); font-weight: 600; }
  .wizard-step-dot { display: inline-flex; align-items: center; justify-content: center; width: 1.35rem; height: 1.35rem; border-radius: 50%; border: 1px solid var(--border-default); font-size: var(--text-xs); }
  .wizard-step.active .wizard-step-dot { border-color: var(--accent); background: var(--accent); color: var(--on-accent); }
  .wizard-step.done .wizard-step-dot { border-color: var(--success); color: var(--success); }
  .wizard-step-sep { flex: 1 1 1rem; min-width: 1rem; height: 1px; background: var(--border-default); }
  
  .wizard-head { margin-bottom: var(--spacing-lg); }
  .wizard-panel-title { font-size: 1.0625rem; font-weight: 600; color: var(--text-primary); }
  .wizard-panel-sub { font-size: var(--text-sm); color: var(--text-secondary); margin-top: 0.2rem; }
  
  .layout { display: grid; grid-template-columns: minmax(0, 1fr); gap: var(--spacing-lg); align-items: start; }
  @media (min-width: 1100px) { .layout.with-aside { grid-template-columns: minmax(0, 1fr) var(--wizard-aside-width, 24rem); } }
  
  .plan { display: grid; gap: 0.5rem; }
  .plan-line { display: grid; grid-template-columns: 1.3rem 1fr; gap: 0.5rem; font-size: var(--text-base); }
  .plan-mark { color: var(--text-secondary); padding-top: 0.15rem; }
  .plan-mark svg { display: block; }
  .plan-why { font-size: var(--text-sm); color: var(--text-secondary); margin-top: 0.1rem; }
  
  .seg { display: inline-flex; border: 1.5px solid var(--border-input); border-radius: var(--radius-md); overflow: hidden; }
  .seg button { border: 0; background: transparent; padding: 0.5rem 0.9rem; font: inherit; font-family: var(--font-mono); font-size: var(--text-sm); color: var(--text-secondary); cursor: pointer; }
  .seg button[aria-pressed='true'] { background: var(--accent-subtle); color: var(--accent-text); font-weight: 600; }
  .seg button:focus-visible { outline: 2px solid var(--focus-ring); outline-offset: -2px; }
  
  .review-group { border: 1px solid var(--border-default); border-radius: var(--radius-inner); padding: var(--spacing-md) var(--spacing-lg); margin-bottom: var(--spacing-md); background: var(--surface); }
  .review-head { display: flex; justify-content: space-between; align-items: center; gap: var(--spacing-md); margin-bottom: 0.5rem; }
  .review-head h2 { margin: 0; font-size: var(--text-base); font-weight: 600; }
  .review-change { background: none; border: 0; padding: 0; font: inherit; font-size: var(--text-sm); color: var(--accent); cursor: pointer; text-decoration: underline; }
  .review-change:focus-visible { outline: 2px solid var(--focus-ring); outline-offset: 2px; border-radius: var(--radius-sm); }
  .review-row { display: grid; grid-template-columns: 9rem 1fr; gap: 0.75rem; padding: 0.375rem 0; font-size: var(--text-base); border-top: 1px solid var(--border-subtle); }
  .review-row:first-of-type { border-top: 0; }
  .review-label { color: var(--text-secondary); }
  .review-value { min-width: 0; overflow-wrap: anywhere; }
  
  .aside .review-row { grid-template-columns: 1fr auto; }
  .aside .chip { white-space: nowrap; }
`;
