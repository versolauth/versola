import { LitElement, html, css } from 'lit';
import { customElement, property } from 'lit/decorators.js';
import { theme } from '../styles/theme';
import { pageHeadStyles } from '../styles/shell';
import './nav-toggle';

@customElement('content-header')
export class ContentHeader extends LitElement {
  @property({ type: String }) title = '';
  @property({ type: String }) description = '';

  static styles = [
    theme,
    css`
      :host {
        display: block;
        container: pagehead / inline-size;
      }

      .header-container {
        display: flex;
        justify-content: space-between;
        align-items: stretch;
        gap: var(--spacing-md) 6rem;
        flex-wrap: wrap; /* the actions drop under the title before the title breaks */
      }

      .header-info {
        flex: 1 1 20rem;
        max-width: fit-content;
        min-width: 0; /* let a long title wrap instead of stretching the row */
      }

      /* The toggle is display:none above the breakpoint, so on desktop this row
         collapses to just the title and the gap contributes nothing. */
      .title-row {
        display: flex;
        align-items: center;
        gap: var(--spacing-md);
        min-width: 0;
      }

      .header-description {
        font-size: var(--text-base);
        color: var(--text-secondary);
        margin: 0.5rem 0 0;
      }

      .header-actions {
        position: relative;
        display: flex;
        align-items: flex-start;
        gap: 0.5rem;
        flex-wrap: wrap;
        justify-content: flex-end;
        margin-left: auto;
      }

      /* The slanted joint of the plate, before the actions, where there is room beside the title. */
      @container pagehead (min-width: 800px) {
        .header-actions::before {
          content: '';
          position: absolute;
          top: -2rem;
          bottom: -1rem;
          right: calc(100% + 1.25rem);
          width: 64px;
          background: var(--header-cut) center / 100% 100% no-repeat;
          pointer-events: none;
        }
      }

      @media (max-width: 768px) {
        .header-container {
          flex-direction: column;
        }

        /* In a column the basis would be a height. */
        .header-info {
          flex: 0 0 auto;
        }

      }
    `,
    pageHeadStyles,
  ];

  render() {
    return html`
      <div class="header-container page-head">
        <div class="header-info page-head-text">
          <div class="title-row">
            <versola-nav-toggle></versola-nav-toggle>
            <h1>${this.title}</h1>
          </div>
          ${this.description ? html`
            <p class="header-description">${this.description}</p>
          ` : ''}
        </div>

        <div class="header-actions">
          <slot name="actions"></slot>
        </div>
      </div>
    `;
  }
}
