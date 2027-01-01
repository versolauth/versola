import { LitElement, html, css, nothing, type TemplateResult } from 'lit';
import { customElement, property, state } from 'lit/decorators.js';
import { theme } from '../styles/theme';
import { cardStyles, chipStyles, iconButtonStyles, methodBadgeStyles, rowStyles, tagStyles } from '../styles/components';
import { statusIcon } from './status-icon';

export type DataTableColumn<T> = {
  id: string;
  label: string;
  /** The header is read by screen readers only (the actions column). */
  srOnly?: boolean;
  /** Extra class on the cell, for a screen's own column widths. */
  class?: string;
  cell: (row: T) => unknown;
};

export type RowMenuItem = {
  label: string;
  onSelect: () => void;
  danger?: boolean;
  /** When the visible label is not specific enough on its own (`Delete client alpha-web`). */
  ariaLabel?: string;
  /** Shown but inert, with the reason as its title (`Pick another default first`). */
  disabledReason?: string;
};

/**
 * The list table of a section: a card with column headers and one row per record. The first
 * column is the record's name (a `.row-link` that opens it); the last, when `menuItems` is set,
 * is a `...` button with a menu (open, copy ID, delete) — nothing in a list edits.
 *
 * The row menu is the WAI-ARIA menu button pattern: click, Enter, Space or the arrows open it with
 * an item focused; the arrows move with wrap, Home and End jump; Escape closes and returns focus to
 * the trigger; Tab and a click elsewhere close; `aria-expanded` on the trigger says which.
 *
 * Below 720px the table becomes a stack of cards: the header row moves off screen (still read by
 * screen readers), each row is a grid with the name on the left and the menu on the right, the
 * other cells stacked under them with their column label above each value.
 *
 * Cells are rendered here, so the styles a cell can rely on are the ones in this file
 * (`.row-link`, `.row-title`, `.row-id`, `.muted`, `.type-label`, `.icon`, chips).
 */
@customElement('versola-data-table')
export class VersolaDataTable<T = unknown> extends LitElement {
  @property({ attribute: false }) columns: DataTableColumn<T>[] = [];
  @property({ attribute: false }) rows: T[] = [];
  @property({ attribute: false }) rowKey: (row: T) => string = row => String(row);
  @property({ attribute: false }) menuItems: ((row: T) => RowMenuItem[]) | null = null;
  /** The accessible name of a row's menu button, e.g. `Actions for alpha-web`. */
  @property({ attribute: false }) menuLabel: (row: T) => string = row => `Actions for ${this.rowKey(row)}`;
  /** The row whose record is open next to the table (the side panel); drawn selected. */
  @property({ type: String }) selectedKey: string | null = null;
  /** A click anywhere on a row (outside its menu) fires `row-select` with the row; the row's
   *  `.row-link` button stays the keyboard way in. */
  @property({ type: Boolean }) selectable = false;
  /** Inside a record card: no outline of its own, the card's edge is the table's. */
  @property({ type: Boolean, reflect: true }) flush = false;
  @state() private openMenuKey: string | null = null;

  static styles = [
    theme,
    cardStyles,
    chipStyles,
    tagStyles,
    methodBadgeStyles,
    iconButtonStyles,
    css`
      :host {
        display: block;
      }

      .table-card {
        padding: 0;
        /* The card mode below answers to the room the table has, not the window: a side panel
           takes part of it. */
        container: table / inline-size;
      }

      /* The band of the header and the light of a row follow the card's corners. An open row menu may
         leave the card, so while one is open nothing is cut and the corner cells are rounded instead. */
      .table-card:not(:has([role='menu'])) {
        overflow: clip;
      }

      .table-card:has([role='menu']) thead tr {
        background: none;
      }

      .table-card:has([role='menu']) thead th {
        background: var(--card-head);
      }

      .table-card:has([role='menu']) thead th:first-child {
        border-top-left-radius: var(--table-top-radius, 19px);
      }

      .table-card:has([role='menu']) thead th:last-child {
        border-top-right-radius: var(--table-top-radius, 19px);
      }

      .table-card:has([role='menu']) tbody tr:last-child {
        background: none;
      }

      /* Inside a record card the outer card draws the edge; only the bottom corners are the table's. */
      :host([flush]) .table-card {
        --table-top-radius: 0;
        border: 0;
        border-radius: 0 0 19px 19px;
        background: none;
        box-shadow: none;
      }

      table {
        width: 100%;
        /* Not collapse: a collapsed table ignores the radius of its corner cells. */
        border-collapse: separate;
        border-spacing: 0;
      }

      th {
        text-align: left;
        padding: 0.75rem var(--spacing-md);
        border-bottom: 1px solid var(--border-default);
      }

      td {
        padding: 0.875rem var(--spacing-md);
        border-bottom: 1px solid var(--border-subtle);
        vertical-align: middle;
        font-size: var(--text-base);
        color: var(--text-primary);
      }

      tbody tr:last-child td {
        border-bottom: 0;
      }

      tr.selectable {
        cursor: pointer;
      }

      .sr-only {
        position: absolute;
        width: 1px;
        height: 1px;
        overflow: hidden;
        clip: rect(0 0 0 0);
        white-space: nowrap;
      }

      /* ── cell idioms ── */
      .row-link {
        display: flex;
        flex-direction: column;
        gap: 0.125rem;
        background: none;
        border: 0;
        padding: 0;
        font: inherit;
        text-align: left;
        cursor: pointer;
        color: inherit;
        min-height: 1.5rem;
      }

      .row-flags {
        margin-top: 0.25rem;
      }

      .row-link:hover .row-title {
        color: var(--accent);
        text-decoration: underline;
      }

      .row-link:focus-visible {
        outline: 2px solid var(--focus-ring);
        outline-offset: 2px;
        border-radius: var(--radius-sm);
      }

      .row-title {
        font-weight: 600;
        font-size: var(--text-md);
      }

      /* Under a name the ID is the second line; on its own it is the record. */
      .row-title + .row-id {
        color: var(--text-muted);
      }

      .row-id {
        font-family: var(--font-mono);
        font-size: var(--text-base);
        color: var(--accent);
        /* An ID is never broken inside: it is cut with an ellipsis, the full value in its title. */
        display: block;
        max-width: 9.5rem;
        min-width: 8rem;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }

      /* A record named by an ID (a resource): the ID is the title, in mono and the accent, never
         broken inside; a muted line under it (.row-host) carries the host, which breaks only
         where a <wbr> allows it (after a dot). */
      .row-title.mono {
        font-family: var(--font-mono);
        font-size: var(--text-base);
        color: var(--accent);
        overflow-wrap: normal;
        word-break: normal;
      }

      .row-host {
        font-family: var(--font-mono);
        font-size: var(--text-sm);
        font-weight: 400;
        color: var(--text-secondary);
        overflow-wrap: normal;
        word-break: normal;
      }

      /* A cell that holds a few short lines (a resource's endpoints, its clients). */
      .cell-lines {
        display: grid;
        gap: 0.375rem;
        justify-items: start;
      }

      .cell-flow {
        display: flex;
        flex-wrap: wrap;
        gap: 0.375rem 0.75rem;
        align-items: center;
      }

      .cell-line {
        display: inline-flex;
        flex-wrap: wrap;
        gap: 0.125rem 0.5rem;
        align-items: center;
        font-family: var(--font-mono);
        font-size: var(--text-sm);
      }

      /* A column whose ID is what the operator came for (a user): shown whole, never cut. */
      td.full-id .row-id {
        max-width: none;
      }

      /* In a card there is no room beside the menu: the ID wraps at its hyphens, never inside a group. */
      @container table (max-width: 640px) {
        td.full-id .row-id {
          white-space: normal;
          overflow-wrap: normal;
        }
      }

      .muted {
        color: var(--text-secondary);
      }

      .type-label {
        display: inline-flex;
        gap: 0.5rem;
        align-items: center;
      }

      .type-label .icon {
        color: var(--text-secondary);
      }

      .icon {
        flex: none;
        vertical-align: -3px;
      }

      /* ── row menu ── */
      .cell-actions {
        width: 3rem;
        position: relative;
        text-align: right;
      }

      .menu-button {
        color: var(--text-primary);
        border: 1.5px solid var(--border-input);
        min-width: 2rem;
        min-height: 2rem;
        border-radius: var(--radius-md);
      }

      .menu-button:hover {
        border-color: var(--text-primary);
        color: var(--text-primary);
      }

      .menu {
        position: absolute;
        right: var(--spacing-md);
        top: 2.75rem;
        z-index: var(--z-dropdown);
        min-width: 11rem;
        display: flex;
        flex-direction: column;
        padding: 0.375rem;
        border: 1px solid var(--border-default);
        border-radius: var(--radius-inner);
        background: var(--surface-raised);
        box-shadow: var(--shadow-card);
        text-align: left;
      }

      .menu button {
        min-height: 2rem;
        padding: 0 0.75rem;
        border: 0;
        border-radius: var(--radius-sm);
        background: none;
        color: var(--text-primary);
        font: inherit;
        font-size: var(--text-base);
        text-align: left;
        cursor: pointer;
      }

      .menu button:has(.why) {
        padding-block: 0.375rem;
        max-width: 16rem;
      }

      .menu button:hover {
        background: var(--surface-inset);
      }

      .menu button:focus-visible {
        outline: 2px solid var(--focus-ring);
        outline-offset: -2px;
      }

      .menu button.danger {
        color: var(--danger);
      }

      .menu button[aria-disabled='true'] {
        color: var(--text-muted);
        cursor: default;
      }

      .menu .why {
        display: block;
        margin-top: 0.125rem;
        font-size: var(--text-xs);
        font-weight: 400;
        color: var(--text-secondary);
        white-space: normal;
      }

      .menu button[aria-disabled='true']:hover {
        background: none;
      }

      /* A tag in a cell is one line, cut with an ellipsis. */
      td .tag {
        display: inline-block;
        max-width: 100%;
        box-sizing: border-box;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }

      /* ── between the cards and the table ──
         Six columns and more do not fit here: a row is a grid of its name, its menu and the other cells
         three in a line, each under its column label. */
      @container table (min-width: 641px) and (max-width: 940px) {
        table:has(th:nth-child(6)) thead {
          position: absolute;
          left: -9999px;
        }

        table:has(th:nth-child(6)),
        table:has(th:nth-child(6)) tbody {
          display: block;
        }

        table:has(th:nth-child(6)) tbody tr {
          display: grid;
          grid-template-columns: repeat(3, minmax(0, 1fr)) 2.5rem;
          gap: 0.875rem var(--spacing-md);
          padding: var(--spacing-md);
          border-bottom: 1px solid var(--line-row);
        }

        table:has(th:nth-child(6)) tbody tr:last-child {
          border-bottom: 0;
        }

        table:has(th:nth-child(6)) td {
          display: block;
          width: auto;
          min-width: 0;
          padding: 0;
          border: 0;
        }

        table:has(th:nth-child(6)) td:first-child {
          grid-column: 1 / 4;
        }

        table:has(th:nth-child(6)) td:nth-child(3n + 2) {
          grid-column: 1;
        }

        table:has(th:nth-child(6)) td:nth-child(3n + 3) {
          grid-column: 2;
        }

        table:has(th:nth-child(6)) td:nth-child(3n + 4) {
          grid-column: 3;
        }

        table:has(th:nth-child(6)) td.cell-actions {
          grid-column: 4;
          grid-row: 1;
        }

        table:has(th:nth-child(6)) td[data-label]:not(:first-child)::before {
          content: attr(data-label);
          display: block;
          margin-bottom: 0.1875rem;
          font-size: var(--text-xs);
          color: var(--text-secondary);
        }
      }

      /* ── card mode ──
         The table keeps its semantics: every element carries its ARIA table role explicitly (see
         render), so changing display here does not strip them (Safari/VoiceOver drop implicit
         roles on a display: block table), and the header row stays in the accessibility tree off
         screen. Each cell shows its column label through data-label. */
      @container table (max-width: 640px) {
        .row-id {
          max-width: 100%;
        }

        thead {
          position: absolute;
          left: -9999px;
        }

        table,
        tbody,
        tr,
        td {
          display: block;
        }

        tr {
          display: grid;
          grid-template-columns: minmax(0, 1fr) auto;
          gap: 0.5rem var(--spacing-md);
          padding: var(--spacing-md);
          border-bottom: 1px solid var(--line-row);
        }

        tbody tr:last-child {
          border-bottom: 0;
        }

        td {
          padding: 0;
          border: 0;
        }

        td:first-child {
          grid-column: 1;
        }

        .cell-actions {
          grid-row: 1;
          grid-column: 2;
          width: auto;
        }

        td:not(:first-child):not(.cell-actions) {
          grid-column: 1 / -1;
        }

        td[data-label]:not(:first-child)::before {
          content: attr(data-label);
          display: block;
          margin-bottom: 0.125rem;
          font-size: var(--text-xs);
          color: var(--text-secondary);
        }

        .menu {
          right: 0;
          top: 2.25rem;
        }
      }
    `,
    rowStyles,
  ];

  connectedCallback() {
    super.connectedCallback();
    document.addEventListener('click', this.handleOutsideClick);
  }

  disconnectedCallback() {
    document.removeEventListener('click', this.handleOutsideClick);
    super.disconnectedCallback();
  }

  private readonly handleOutsideClick = (event: Event) => {
    if (this.openMenuKey && !event.composedPath().includes(this)) this.openMenuKey = null;
  };

  private menuItemElements(): HTMLElement[] {
    return Array.from(this.shadowRoot?.querySelectorAll<HTMLElement>('[role="menuitem"]') ?? []);
  }

  private focusMenuItem(index: number) {
    const all = this.menuItemElements();
    all[(index + all.length) % all.length]?.focus();
  }

  /** Opens a row's menu with its first item focused: the WAI-ARIA menu button pattern, like the
    * theme switcher's listbox. `last` focuses the last item (ArrowUp on the trigger). */
  private async openMenu(key: string, last = false) {
    this.openMenuKey = key;
    await this.updateComplete;
    this.focusMenuItem(last ? -1 : 0);
  }

  private closeMenu(returnFocus: boolean) {
    const key = this.openMenuKey;
    this.openMenuKey = null;
    if (returnFocus && key !== null) this.shadowRoot?.querySelector<HTMLElement>(`[data-menu-for="${CSS.escape(key)}"]`)?.focus();
  }

  /** An ID cut by its ellipsis still reads in full from its title. */
  protected updated() {
    for (const id of this.shadowRoot?.querySelectorAll<HTMLElement>('.row-id') ?? []) {
      if (!id.title) id.title = id.textContent?.trim() ?? '';
    }
  }

  /** Moves focus to a row's `.row-link`: where the side panel returns focus on Escape. */
  focusRow(key: string) {
    this.shadowRoot?.querySelector<HTMLElement>(`tr[data-key="${CSS.escape(key)}"] .row-link`)?.focus();
  }

  private handleRowClick(event: Event, row: T) {
    if (!this.selectable) return;
    // Selecting text in a row is not opening it.
    if (window.getSelection()?.toString()) return;
    // The menu button and its items act on their own; a click there is not a row selection.
    const path = event.composedPath();
    if (path.some(node => node instanceof HTMLElement && node.classList.contains('cell-actions'))) return;
    this.dispatchEvent(new CustomEvent('row-select', { detail: { row }, bubbles: true, composed: true }));
  }

  private handleTriggerClick(key: string) {
    if (this.openMenuKey === key) this.closeMenu(true);
    else void this.openMenu(key);
  }

  private handleTriggerKey(event: KeyboardEvent, key: string) {
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      void this.openMenu(key, event.key === 'ArrowUp');
    } else if (event.key === 'Escape' && this.openMenuKey === key) {
      event.preventDefault();
      this.closeMenu(true);
    }
  }

  private handleMenuKey(event: KeyboardEvent, index: number) {
    switch (event.key) {
      case 'ArrowDown': this.focusMenuItem(index + 1); break;
      case 'ArrowUp': this.focusMenuItem(index - 1); break;
      case 'Home': this.focusMenuItem(0); break;
      case 'End': this.focusMenuItem(-1); break;
      case 'Escape': this.closeMenu(true); break;
      case 'Tab': this.closeMenu(false); return;
      default: return;
    }
    event.preventDefault();
  }

  private renderMenu(row: T, key: string): TemplateResult | typeof nothing {
    if (!this.menuItems) return nothing;
    const items = this.menuItems(row);
    const open = this.openMenuKey === key;
    const label = this.menuLabel(row);
    return html`
      <td class="cell-actions" role="cell">
        <button type="button" class="icon-button menu-button" data-menu-for=${key}
          aria-label=${label} aria-haspopup="menu" aria-expanded=${open}
          @click=${() => this.handleTriggerClick(key)}
          @keydown=${(e: KeyboardEvent) => this.handleTriggerKey(e, key)}>
          ${statusIcon('dots', 'icon')}
        </button>
        ${open ? html`
          <div class="menu" role="menu" aria-label=${label}>
            ${items.map((item, index) => html`
              <button type="button" role="menuitem" tabindex="-1" class=${item.danger ? 'danger' : ''}
                aria-label=${item.ariaLabel ?? nothing} aria-disabled=${item.disabledReason ? 'true' : nothing} title=${item.disabledReason || nothing}
                @keydown=${(e: KeyboardEvent) => this.handleMenuKey(e, index)}
                @click=${() => { if (item.disabledReason) return; this.closeMenu(false); item.onSelect(); }}>${item.label}${item.disabledReason ? html`<span class="why">${item.disabledReason}</span>` : nothing}</button>
            `)}
          </div>` : ''}
      </td>
    `;
  }

  render() {
    return html`
      <div class="card table-card">
        <table role="table">
          <thead role="rowgroup">
            <tr role="row">
              ${this.columns.map(column => html`
                <th scope="col" role="columnheader">${column.srOnly ? html`<span class="sr-only">${column.label}</span>` : column.label}</th>
              `)}
              ${this.menuItems ? html`<th scope="col" role="columnheader"><span class="sr-only">Actions</span></th>` : ''}
            </tr>
          </thead>
          <tbody role="rowgroup">
            ${this.rows.map(row => {
              const key = this.rowKey(row);
              return html`
                <tr role="row" data-key=${key} class=${this.selectable ? 'selectable' : nothing}
                  aria-current=${this.selectedKey !== null && this.selectedKey === key ? 'true' : nothing}
                  @click=${(e: Event) => this.handleRowClick(e, row)}>
                  ${this.columns.map(column => html`
                    <td role="cell" class=${column.class ?? nothing} data-label=${column.srOnly ? nothing : column.label}>${column.cell(row)}</td>`)}
                  ${this.renderMenu(row, key)}
                </tr>
              `;
            })}
          </tbody>
        </table>
      </div>
    `;
  }
}
