import { LitElement, html, css } from 'lit';
import { customElement, property } from 'lit/decorators.js';
import { theme } from '../styles/theme';
import { pageHeadStyles } from '../styles/shell';
import { chipStyles, iconButtonStyles, tagStyles } from '../styles/components';
import { copyToClipboard } from '../utils/helpers';
import { statusIcon } from './status-icon';
import './nav-toggle';

export type Crumb = { label: string; onSelect?: () => void };

/**
 * The top of a record's page: the breadcrumb back to its list, the title, and a meta row with
 * the record's ID (and a button that copies it) followed by the chips that say what the record
 * is (`meta`: its kind, its security status, a warning, when it was created).
 *
 * `crumbs` are the ancestors; the last one is the current page and has no `onSelect`.
 */
@customElement('versola-record-header')
export class VersolaRecordHeader extends LitElement {
  @property({ attribute: false }) crumbs: Crumb[] = [];
  @property({ type: String }) heading = '';
  /** The record's identifier, shown in monospace with a copy button. */
  @property({ type: String }) recordId = '';
  /** What the ID is called in the copy button's name: `Copy client ID`. */
  @property({ type: String }) idLabel = 'ID';
  /** The ID is the title (a record that has no other name): the meta row then carries only the
   *  copy button, so the ID is not printed twice, and the title is set in mono. */
  @property({ type: Boolean }) idAsTitle = false;
  @property({ attribute: false }) meta: unknown = null;

  static styles = [
    theme,
    chipStyles,
    tagStyles,
    iconButtonStyles,
    css`
      :host {
        display: block;
      }

      /* The drawer's button (phones only) leads the breadcrumb, or the title of a page without one. */
      .lead {
        display: flex;
        align-items: center;
        gap: var(--spacing-md);
        min-width: 0;
      }

      .lead.with-crumbs {
        margin-bottom: var(--spacing-md);
      }

      .crumbs {
        display: flex;
        gap: 0.5rem;
        align-items: center;
        flex-wrap: wrap;
        font-size: var(--text-sm);
        color: var(--text-secondary);
      }

      .crumb-link {
        background: none;
        border: 0;
        padding: 0.25rem 0;
        min-height: 1.5rem;
        font: inherit;
        color: var(--accent);
        cursor: pointer;
      }

      .crumb-link:hover {
        text-decoration: underline;
      }

      .crumb-link:focus-visible {
        outline: 2px solid var(--focus-ring);
        outline-offset: 2px;
        border-radius: var(--radius-sm);
      }

      /* The page's one primary action, when the record is its own editor (a form, a theme). */
      .view-top {
        display: flex;
        justify-content: space-between;
        align-items: flex-start;
        gap: var(--spacing-md);
      }

      .view-head {
        min-width: 0;
      }

      .view-actions {
        flex: none;
      }

      .view-meta {
        margin-top: var(--spacing-sm);
        display: flex;
        flex-wrap: wrap;
        gap: var(--spacing-sm);
        align-items: center;
      }

      .view-title.mono {
        font-family: var(--font-mono);
        letter-spacing: -0.01em;
      }

      .record-id {
        font-family: var(--font-mono);
        font-size: var(--text-base);
        color: var(--text-muted);
        word-break: break-all;
      }

      .muted {
        color: var(--text-secondary);
      }
    `,
    pageHeadStyles,
  ];

  render() {
    return html`
      <div class="page-head">
      ${this.crumbs.length ? html`
        <div class="lead with-crumbs">
        <versola-nav-toggle></versola-nav-toggle>
        <nav class="crumbs" aria-label="Breadcrumb">
          ${this.crumbs.map((crumb, index) => html`
            ${index > 0 ? html`<span aria-hidden="true">›</span>` : ''}
            ${crumb.onSelect
              ? html`<button type="button" class="crumb-link" @click=${crumb.onSelect}>${crumb.label}</button>`
              : html`<span aria-current="page">${crumb.label}</span>`}
          `)}
        </nav>
        </div>` : ''}
      <div class="view-top">
      <div class="view-head page-head-text">
        <div class="lead">
          ${this.crumbs.length ? '' : html`<versola-nav-toggle></versola-nav-toggle>`}
          <h1 class="view-title ${this.idAsTitle ? 'mono' : ''}">${this.heading}</h1>
        </div>
        <div class="view-meta">
          ${this.recordId ? html`
            ${this.idAsTitle ? '' : html`<span class="record-id">${this.recordId}</span>`}
            <button type="button" class="icon-button" aria-label=${`Copy ${this.idLabel}`} title=${`Copy ${this.idLabel}`}
              @click=${() => copyToClipboard(this.recordId)}>${statusIcon('copy', 'icon')}</button>
          ` : ''}
          ${this.meta}
        </div>
      </div>
      <div class="view-actions"><slot name="actions"></slot></div>
      </div>
      </div>
    `;
  }
}
