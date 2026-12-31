import { LitElement, html, css, nothing } from 'lit';
import { customElement, property, state } from 'lit/decorators.js';
import { theme } from '../styles/theme';
import { bannerStyles, buttonStyles, cardStyles, chipStyles, formStyles, recordStyles } from '../styles/components';
import { deleteCellLimits, fetchAntifraudCellSettings, fetchCellLimitOverrides, putCellLimits, type ApiError } from '../utils/central-api';
import {
  SMS_FIELDS, VELOCITY_FIELDS, VELOCITY_KEYS, draftOf, effectiveLimits, limitsOf, smsText, velocityText,
  type CellLimits, type CellSettings, type DraftErrors, type LimitsDraft, type VelocityKey, type VelocityDraft,
} from '../utils/cell-limits';
import { confirmDestructiveAction } from '../utils/confirm-dialog';
import { statusIcon } from './status-icon';
import './record-card';

const VELOCITY_NAMES: Record<VelocityKey, { heading: string; what: string }> = {
  ip: { heading: 'Address', what: 'requests from one address (its network)' },
  asn: { heading: 'Autonomous system', what: 'requests from one AS' },
  prefix: { heading: 'Range of numbers', what: 'codes asked for numbers of one range, of one tenant' },
};

/**
 * The limits that belong to one cell: what it applies for an address, an AS, a range of numbers, and for the codes it sends. A limit is counted
 * in the cell, so the value in the antifraud settings is what each cell applies as it is; this card shows what this cell applies, whether it
 * is the settings' or its own, and lets an operator with `antifraud:operate` give the cell its own and take it away. The settings themselves are
 * not edited here: they are central's, one for every cell.
 */
@customElement('versola-cell-limits')
export class VersolaCellLimits extends LitElement {
  @property({ type: String }) cellId = '';
  /** `antifraud:read`: without it the card is not shown. */
  @property({ type: Boolean }) canRead = false;
  /** `antifraud:operate`: changes the override. */
  @property({ type: Boolean }) canOperate = false;
  /** In a side panel: the cards sit flat, with tighter padding (`.record-compact`). */
  @property({ type: Boolean }) compact = false;

  @state() private settings: CellSettings | null = null;
  @state() private override: CellLimits | null = null;
  @state() private isLoading = false;
  @state() private loadError = '';
  @state() private editing = false;
  @state() private draft: LimitsDraft | null = null;
  @state() private errors: DraftErrors = {};
  @state() private submitted = false;
  @state() private formError = '';
  @state() private isSaving = false;
  @state() private actionError = '';

  static styles = [
    theme, buttonStyles, cardStyles, chipStyles, bannerStyles, formStyles, recordStyles,
    css`
      :host { display: block; }
      .limit-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(9.5rem, 1fr)); gap: var(--spacing-md); margin-top: var(--spacing-sm); }
      fieldset.member { border: 1px solid var(--border); border-radius: var(--radius-inner); padding: var(--spacing-md); margin: 0 0 var(--spacing-md); min-width: 0; }
      fieldset.member legend { padding: 0 var(--spacing-xs); font-weight: 600; }
      .member-switch { display: flex; align-items: center; gap: var(--spacing-sm); }
      .member-switch input { width: 1.1rem; height: 1.1rem; }
      textarea.prefixes { width: 100%; box-sizing: border-box; min-height: 5rem; font-family: var(--font-mono); }
      .editor-actions { display: flex; gap: var(--spacing-sm); justify-content: flex-end; margin-top: var(--spacing-md); }
      .editor-error { margin: 0 0 var(--spacing-md); padding: 0.75rem var(--spacing-md); border: 1px solid var(--danger); border-radius: var(--radius-inner); background: var(--danger-subtle); color: var(--danger-text); font-size: var(--text-sm); }
      .muted { color: var(--text-secondary); }
      .mono { font-family: var(--font-mono); }
      .row-actions { display: flex; gap: var(--spacing-sm); flex-wrap: wrap; }
      .prefix-lines { display: grid; gap: 0.125rem; margin-top: var(--spacing-xs); }
    `,
  ];

  connectedCallback() {
    super.connectedCallback();
    void this.load();
  }

  protected updated(changed: Map<string, unknown>) {
    if (changed.has('cellId') && changed.get('cellId') !== undefined) {
      this.editing = false;
      void this.load();
    }
  }

  private async load() {
    if (!this.canRead || !this.cellId) return;
    this.isLoading = true;
    this.loadError = '';
    try {
      const [settings, overrides] = await Promise.all([fetchAntifraudCellSettings(), fetchCellLimitOverrides()]);
      this.settings = settings;
      this.override = overrides[this.cellId] ?? null;
    } catch (error) {
      this.loadError = error instanceof Error ? error.message : 'Could not read the limits.';
    } finally {
      this.isLoading = false;
    }
  }

  private startEdit() {
    if (!this.settings) return;
    this.draft = draftOf(this.settings, this.override);
    this.errors = {};
    this.submitted = false;
    this.formError = '';
    this.editing = true;
  }

  private cancelEdit() {
    this.editing = false;
    this.formError = '';
  }

  private setVelocity(key: VelocityKey, patch: Partial<VelocityDraft>) {
    if (!this.draft) return;
    this.draft = { ...this.draft, [key]: { ...this.draft[key], ...patch } };
    if (this.submitted) this.errors = limitsOf(this.draft).errors;
  }

  private setSms(patch: Partial<LimitsDraft['sms']>) {
    if (!this.draft) return;
    this.draft = { ...this.draft, sms: { ...this.draft.sms, ...patch } };
    if (this.submitted) this.errors = limitsOf(this.draft).errors;
  }

  private async save(event: Event) {
    event.preventDefault();
    if (this.isSaving || !this.draft) return;
    this.submitted = true;
    const { limits, errors } = limitsOf(this.draft);
    this.errors = errors;
    this.formError = '';
    if (Object.keys(errors).length > 0) return;
    this.isSaving = true;
    try {
      this.override = await putCellLimits(this.cellId, limits);
      this.editing = false;
    } catch (error) {
      const failure = error as ApiError;
      // central's reason is auth's, in plain text.
      this.formError = failure.status === 400 && failure.bodyText ? failure.bodyText : failure.message || 'Could not save the limits.';
    } finally {
      this.isSaving = false;
    }
  }

  private async reset() {
    this.actionError = '';
    const confirmed = await confirmDestructiveAction({
      title: 'Reset to the default',
      messagePrefix: 'Cell ',
      messageSubject: this.cellId,
      messageSuffix: ' goes back to the limits of the antifraud settings. The override is removed.',
      confirmLabel: 'Reset',
    });
    if (!confirmed) return;
    try {
      await deleteCellLimits(this.cellId);
      this.override = null;
    } catch (error) {
      const failure = error as ApiError;
      // 404: it is gone already; what the cell applies is the default either way.
      if (failure.status === 404) this.override = null;
      else this.actionError = failure.message || 'Could not reset the limits.';
    }
  }

  private row(label: string, value: unknown) {
    return html`<versola-record-row .label=${label} .value=${value}></versola-record-row>`;
  }

  private velocityRow(key: VelocityKey, settings: CellSettings, effective: CellSettings) {
    const overridden = !!this.override?.[key];
    return this.row(VELOCITY_NAMES[key].heading, html`
      <div>${velocityText(effective[key])} ${overridden ? html`<span class="chip">Override</span>` : ''}</div>
      ${overridden ? html`<div class="hint">Default: ${velocityText(settings[key])}</div>` : html`<div class="hint">Limit on ${VELOCITY_NAMES[key].what}.</div>`}
    `);
  }

  private smsRow(settings: CellSettings, effective: CellSettings) {
    const overridden = !!this.override?.smsLimits;
    const lines = (limits: CellSettings['smsLimits']) => Object.keys(limits.byPrefix).sort().map(prefix => html`<div class="mono">+${prefix}: ${smsText(limits.byPrefix[prefix])}</div>`);
    return this.row('Codes sent', html`
      <div>${smsText(effective.smsLimits.default)} ${overridden ? html`<span class="chip">Override</span>` : ''}</div>
      <div class="prefix-lines">${lines(effective.smsLimits)}</div>
      ${overridden
        ? html`<div class="hint">Default: ${smsText(settings.smsLimits.default)}${Object.keys(settings.smsLimits.byPrefix).length ? `, and ${Object.keys(settings.smsLimits.byPrefix).length} prefix(es)` : ''}</div>`
        : html`<div class="hint">Limit on the codes sent to one range of numbers within an hour.</div>`}
    `);
  }

  private renderView(settings: CellSettings) {
    const effective = effectiveLimits(settings, this.override);
    const overridden = !!this.override;
    return html`
      ${this.row('Source', html`
        <div><span class="chip ${overridden ? '' : 'ok'}">${overridden ? 'Overrides the default limits' : 'Uses the default settings'}</span></div>
        <div class="hint">${overridden ? 'This cell applies its own limits where marked; the rest are the default settings.' : 'This cell applies the limits of the antifraud settings as they are.'}</div>`)}
      ${VELOCITY_KEYS.map(key => this.velocityRow(key, settings, effective))}
      ${this.smsRow(settings, effective)}
      ${this.canOperate && overridden ? this.row('', html`<div class="row-actions"><button type="button" class="btn btn-secondary btn-sm" @click=${() => void this.reset()}>Reset to default</button></div>`) : ''}
    `;
  }

  private velocityFieldset(key: VelocityKey, draft: VelocityDraft, settings: CellSettings) {
    const names = VELOCITY_NAMES[key];
    const error = this.errors[key];
    const disabled = !draft.on;
    return html`
      <fieldset class="member">
        <legend>${names.heading}</legend>
        <label class="member-switch"><input type="checkbox" .checked=${draft.on} @change=${(e: Event) => this.setVelocity(key, { on: (e.target as HTMLInputElement).checked })} />
          Override the limit on ${names.what}</label>
        <div class="hint">Default: ${velocityText(settings[key])}</div>
        <div class="limit-grid">
          ${VELOCITY_FIELDS.map(field => html`
            <div class="form-group">
              <label for="limit-${key}-${field.id}">${field.label}</label>
              <input type="text" inputmode="numeric" id="limit-${key}-${field.id}" class="compact-input mono ${error ? 'input-error' : ''}" autocomplete="off" ?disabled=${disabled}
                .value=${draft[field.id]} aria-invalid=${error ? 'true' : nothing} aria-describedby=${error ? `limit-${key}-error` : nothing}
                @input=${(e: Event) => this.setVelocity(key, { [field.id]: (e.target as HTMLInputElement).value })} />
            </div>`)}
        </div>
        <div class="hint">0 is no limit for a window.</div>
        ${error ? html`<div class="error-message" id="limit-${key}-error" role="alert">${error}</div>` : ''}
      </fieldset>`;
  }

  private smsFieldset(draft: LimitsDraft['sms'], settings: CellSettings) {
    const error = this.errors.sms;
    const disabled = !draft.on;
    return html`
      <fieldset class="member">
        <legend>Codes sent</legend>
        <label class="member-switch"><input type="checkbox" .checked=${draft.on} @change=${(e: Event) => this.setSms({ on: (e.target as HTMLInputElement).checked })} />
          Override the limits on codes sent to a range of numbers</label>
        <div class="hint">Default: ${smsText(settings.smsLimits.default)}${Object.keys(settings.smsLimits.byPrefix).length ? `; ${Object.keys(settings.smsLimits.byPrefix).length} prefix(es) with their own` : ''}. An override replaces the default and its prefixes.</div>
        <div class="limit-grid">
          ${SMS_FIELDS.map(field => html`
            <div class="form-group">
              <label for="limit-sms-${field.id}">${field.label}</label>
              <input type="text" id="limit-sms-${field.id}" class="compact-input mono ${error ? 'input-error' : ''}" autocomplete="off" ?disabled=${disabled}
                .value=${draft[field.id]} aria-invalid=${error ? 'true' : nothing} aria-describedby=${error ? 'limit-sms-error' : nothing}
                @input=${(e: Event) => this.setSms({ [field.id]: (e.target as HTMLInputElement).value })} />
            </div>`)}
        </div>
        <div class="hint">0 is off. A count is 0 or at least 20. A range closes once its minimum volume was sent and fewer than the minimum conversion of them were verified.</div>
        <div class="form-group">
          <label for="limit-sms-prefixes">Prefixes with their own limits</label>
          <textarea id="limit-sms-prefixes" class="prefixes ${error ? 'input-error' : ''}" spellcheck="false" ?disabled=${disabled} .value=${draft.byPrefix}
            aria-describedby="limit-sms-prefixes-hint" @input=${(e: Event) => this.setSms({ byPrefix: (e.target as HTMLTextAreaElement).value })}></textarea>
          <div class="hint" id="limit-sms-prefixes-hint">One per line: the leading digits of the number with its country code, codes per hour, minimum volume, minimum conversion. For example <span class="mono">4915 200 50 0.1</span>. The longest prefix a number starts with decides.</div>
        </div>
        ${error ? html`<div class="error-message" id="limit-sms-error" role="alert">${error}</div>` : ''}
      </fieldset>`;
  }

  private renderEditor(settings: CellSettings) {
    const draft = this.draft!;
    return html`
      <form id="cell-limits-form" @submit=${(e: Event) => void this.save(e)} novalidate>
        ${this.formError ? html`<div class="editor-error" role="alert">${this.formError}</div>` : ''}
        ${this.errors.none ? html`<div class="error-message" role="alert">${this.errors.none}</div>` : ''}
        ${VELOCITY_KEYS.map(key => this.velocityFieldset(key, draft[key], settings))}
        ${this.smsFieldset(draft.sms, settings)}
        <div class="editor-actions">
          <button type="button" class="btn btn-secondary" ?disabled=${this.isSaving} @click=${() => this.cancelEdit()}>Cancel</button>
          <button type="submit" class="btn btn-primary" ?disabled=${this.isSaving}>${this.isSaving ? 'Saving…' : 'Save limits'}</button>
        </div>
      </form>`;
  }

  render() {
    if (!this.canRead) return nothing;
    const subheading = 'What this cell applies. A limit is counted in the cell, so the antifraud settings are what each cell applies unless it has its own.';
    let body: unknown;
    if (this.isLoading && !this.settings) body = html`<div class="muted" role="status">Loading the limits…</div>`;
    else if (this.loadError) body = html`<div class="banner warn" role="alert"><div class="banner-text"><div class="banner-title">${statusIcon('alert')}${this.loadError}</div></div></div>
      <button type="button" class="btn btn-secondary btn-sm" @click=${() => void this.load()}>Retry</button>`;
    else if (!this.settings) body = '';
    else body = html`
      ${this.actionError ? html`<div class="editor-error" role="alert">${this.actionError}</div>` : ''}
      ${this.editing ? this.renderEditor(this.settings) : this.renderView(this.settings)}`;
    // The compact rules of `recordStyles` are written for a wrapper, and the screen's wrapper is outside this shadow root.
    return html`<div class=${this.compact ? 'record-compact' : ''}><versola-record-card heading="Antifraud limits" subheading=${subheading} editLabel="Edit limits"
      ?editable=${this.canOperate && !this.editing && !!this.settings} @edit=${() => this.startEdit()} .body=${body}></versola-record-card></div>`;
  }
}

declare global {
  interface HTMLElementTagNameMap {
    'versola-cell-limits': VersolaCellLimits;
  }
}
