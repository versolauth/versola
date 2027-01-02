import { LitElement, css, html } from 'lit';
import { customElement, property } from 'lit/decorators.js';
import { theme } from '../styles/theme';
import { buttonStyles } from '../styles/components';

@customElement('versola-error-card')
export class VersolaErrorCard extends LitElement {
  @property({ type: String }) message = '';
  @property({ type: String }) heading = 'Could not load data';

  static styles = [
    theme,
    buttonStyles,
    css`
      :host { display: block; }
      .card { padding: var(--spacing-lg); border: 1px solid transparent; border-radius: var(--radius-lg); background: var(--card-fill) padding-box, var(--card-edge) border-box; box-shadow: var(--shadow-card); }
      .empty-state { text-align: center; padding: 3rem; color: var(--text-secondary); }
      .empty-state-icon { font-size: 3rem; margin-bottom: 1rem; }
    `,
  ];

  render() {
    return html`
      <div class="card">
        <div class="empty-state">
          <div class="empty-state-icon">⚠️</div>
          <h3>${this.heading}</h3>
          <p>${this.message}</p>
          <button class="btn btn-primary" @click=${() => this.dispatchEvent(new CustomEvent('retry'))} style="margin-top: 1rem;">
            Retry
          </button>
        </div>
      </div>
    `;
  }
}

declare global { interface HTMLElementTagNameMap { 'versola-error-card': VersolaErrorCard; } }
