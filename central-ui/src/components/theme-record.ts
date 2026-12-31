import { LitElement, html, css, nothing, type PropertyValues, type TemplateResult } from 'lit';
import { customElement, property, state } from 'lit/decorators.js';
import { theme } from '../styles/theme';
import { bannerStyles, buttonStyles, cardStyles, chipStyles, formStyles, recordStyles, segmentedStyles, tagStyles } from '../styles/components';
import type { FormPreview, FormRecord, Locale, ResolvedThemeTokens, ThemeOverrides, ThemePreset, ThemeRecord, ThemeTemplate } from '../types';
import { createTheme, deleteTheme as deleteThemeRequest, renderTheme, updateTheme } from '../utils/central-api';
import { confirmDestructiveAction } from '../utils/confirm-dialog';
import { confirmDiscardDraft } from '../utils/draft-guard';
import { dispatchRecordRoute } from '../utils/record-route';
import { buildPreviewSrcdoc, localeNamesOf, PREVIEW_SANDBOX } from '../utils/preview';
import { isTemplateCss, materialPicture, templateOf } from '../utils/materials';
import { joinNames, overrideKeys, presetHint, tokenLongName, unsavedNames, type ThemeEditState } from '../utils/theme-summary';
import { PAGE_BG_VARIABLE, describe, groupTitle, isHexColour, pixels, trimmed, valueProblem, variableByName, type ThemeVariable, type ThemeVariableCatalog, type VariableValue } from '../utils/theme-variables';
import { pickScenario, renderScenarioControl } from './preview-scenarios';
import { statusIcon } from './status-icon';
import './code-editor';
import './danger-card';
import './nav-toggle';
import './preview-pane';
import './record-header';
import './theme-token-controls';
import type { OverridesChange, VersolaThemeTokenControls } from './theme-token-controls';

/** One row of token overrides; `key` identifies it while the name or the value is edited. A pair token is `split` when it
 *  has its own light and dark values; otherwise `value` is written for both schemes. */
type VariableRow = { key: number; name: string; value: string; light: string; dark: string; split: boolean };

/** Which of a row's values an input edits. */
type RowField = 'value' | 'light' | 'dark';

export type ThemeSaved = { theme: ThemeRecord; created: boolean };

/**
 * One theme's page, which is also its editor. A theme is one of two things.
 * CSS alone: a ready-made look is a stylesheet copied into the theme, and that CSS is then all there is to edit (cards on top,
 * then the CSS card). A theme stored with CSS and no tokens is the same thing with the operator's own stylesheet.
 * Or a base theme (a row of pills, the preview beside
 * it shows the result) with the tokens it overrides (the Look card: each overridden token with a badge and
 * Reset, `Clear overrides`) and an Advanced card after Look: token overrides (single variables of the forms' theming API,
 * each a row with a control matched to it) and optional Custom CSS (collapsed behind "Add custom CSS" while empty, open when
 * the theme has CSS). Central lays them after the CSS generated from the values, token overrides first, so the cascade is
 * base theme, five values, token overrides, custom CSS.
 * Choosing a base or a look moves the theme from one kind to the other; what that would lose is asked about first. Delete is the last card, disabled with the
 * clients that use the theme. A bar sticks to the bottom with Cancel and Save and names what is not
 * saved yet. The preview is a real login form drawn from the theme: a column that stays on screen
 * beside the controls, a band above them below 900px.
 *
 * The record does not fetch: the list passes the themes' presets, the forms to preview and the
 * clients that use this theme, and learns of a save or a delete through `theme-saved` and
 * `theme-deleted`.
 */
@customElement('versola-theme-record')
export class VersolaThemeRecord extends LitElement {
  @property({ attribute: false }) theme!: ThemeRecord;
  @property({ type: Boolean }) isNew = false;
  @property({ type: Boolean }) canManage = false;
  @property({ type: String }) tenantId: string | null = null;
  /** The built-in themes; empty from a central that has none. */
  @property({ attribute: false }) presets: ThemePreset[] = [];
  /** The ready-made looks; empty from a central that has none. */
  @property({ attribute: false }) templates: ThemeTemplate[] = [];
  /** The tokens a theme may set one by one, as central lists them (groups, kinds, descriptions); empty from a central that has none. */
  @property({ attribute: false }) variableCatalog: ThemeVariableCatalog = { groups: [], variables: [] };
  /** Every stored form version, and the states central lists for the built-in forms: the preview renders them. */
  @property({ attribute: false }) forms: FormRecord[] = [];
  @property({ attribute: false }) previews: FormPreview[] = [];
  @property({ attribute: false }) locales: Locale[] = [];
  /** The clients of the tenant that use this theme. */
  @property({ attribute: false }) usedBy: string[] = [];
  /** `created` / `saved`: said once, in a banner. */
  @property({ type: String }) notice = '';

  @state() private editId = '';
  @state() private editCss = '';
  @state() private scope: 'global' | 'tenant' = 'global';
  /** The theme is CSS alone: no base (`base` is then empty), values or token overrides. */
  @state() private cssOnly = false;
  @state() private cssOpen = false;
  @state() private variableRows: VariableRow[] = [];
  private rowKey = 0;
  @state() private base = '';
  @state() private overrides: ThemeOverrides = {};
  /** The colour field holds text that is not a #rrggbb colour (reported by the token controls). */
  @state() private brandInvalid = false;
  @state() private submitted = false;

  @state() private renderedCss = '';
  @state() private renderError = '';
  /** True from an edit until central answers with the stylesheet, so the preview is not mistaken for the current one. */
  @state() private rendering = false;
  @state() private previewFormId = '';
  @state() private previewScenarioId = '';
  @state() private previewWidth = 390;
  /** Starts from the operator's device, so the preview shows what they see on real pages (the page glow exists only in the dark scheme). */
  @state() private previewDark = window.matchMedia('(prefers-color-scheme: dark)').matches;

  @state() private saving = false;
  @state() private error = '';
  @state() private saved: ThemeEditState = { base: '', overrides: {}, variables: {}, css: '' };

  private renderTimer: ReturnType<typeof setTimeout> | undefined;
  /** Bumped by every edit, so an answer to an earlier request is dropped, however it arrives. */
  private renderSeq = 0;

  static styles = [
    theme,
    buttonStyles,
    cardStyles,
    chipStyles,
    tagStyles,
    bannerStyles,
    formStyles,
    recordStyles,
    segmentedStyles,
    css`
      :host {
        display: block;
        --compact-field-max-width: 22.8rem;
      }

      *,
      *::before,
      *::after {
        box-sizing: border-box;
      }

      .form-title {
        font-size: var(--text-4xl);
        font-weight: 800;
        letter-spacing: -0.02em;
        color: var(--text-primary);
        margin: 0;
      }

      .new-head {
        margin-bottom: var(--spacing-lg);
      }

      .layout {
        display: grid;
        grid-template-columns: minmax(0, 1fr) 380px;
        gap: var(--spacing-lg);
        align-items: start;
      }

      @media (min-width: 1360px) {
        .layout {
          grid-template-columns: minmax(0, 1fr) 560px;
        }
      }

      @media (max-width: 899.98px) {
        .layout {
          grid-template-columns: minmax(0, 1fr);
        }

        versola-preview-pane {
          order: -1;
        }
      }

      .controls {
        min-width: 0;
      }

      .controls > * + * {
        margin-top: var(--spacing-md);
      }

      .card-body {
        padding: var(--spacing-md) var(--spacing-lg);
      }

      .hint {
        margin: 0 0 var(--spacing-sm);
        font-size: var(--text-sm);
        color: var(--text-secondary);
      }

      .danger-card .record-card-head {
        flex-wrap: wrap;
      }

      .head-actions {
        display: flex;
        gap: var(--spacing-sm);
        flex: none;
      }

      /* The base theme's pills: the shared segmented buttons, each with its brand colour as a dot. */
      .presets {
        gap: var(--spacing-sm);
      }

      .presets .seg-btn {
        display: inline-flex;
        align-items: center;
        gap: 0.5rem;
        min-height: 2rem;
        padding-left: 0.625rem;
      }

      /* The ready-made looks: a close-up of the material in the scheme the preview shows, its name under it. */
      .group-label {
        margin: 0 0 var(--spacing-sm);
        font-size: var(--text-sm);
        font-weight: 600;
        color: var(--text-secondary);
      }

      .materials {
        display: grid;
        grid-template-columns: repeat(auto-fill, minmax(max(7rem, 30%), 1fr));
        gap: var(--spacing-sm);
        margin-bottom: var(--spacing-md);
      }

      .material {
        padding: 0.375rem;
        font: inherit;
        font-size: var(--text-sm);
        font-weight: 600;
        text-align: left;
        color: var(--text-primary);
        background: transparent;
        border: 1px solid var(--border-default);
        border-radius: var(--radius-md);
        cursor: pointer;
      }

      .material:hover:not(:disabled) {
        border-color: var(--text-secondary);
      }

      .material:focus-visible {
        outline: 2px solid var(--focus-ring);
        outline-offset: 2px;
      }

      .material:disabled {
        cursor: default;
      }

      .material[aria-pressed='true'] {
        border-color: var(--text-primary);
        box-shadow: inset 0 0 0 1px var(--text-primary);
        background: var(--surface-inset);
      }

      .material-picture {
        display: block;
        height: 3.5rem;
        margin-bottom: 0.3125rem;
        border-radius: 6px;
        background: var(--surface-inset) center / cover;
      }

      .dot {
        flex: none;
        width: 0.75rem;
        height: 0.75rem;
        border-radius: 50%;
        box-shadow: 0 0 0 1.5px var(--border-input);
      }

      .seg-active .dot {
        box-shadow: 0 0 0 1.5px var(--bg-page);
      }

      .preset-hint {
        margin: var(--spacing-sm) 0 0;
        font-size: var(--text-sm);
        color: var(--text-secondary);
      }

      /* ── the bar ── */
      .bar {
        position: sticky;
        bottom: 0;
        z-index: var(--z-dropdown);
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        gap: var(--spacing-sm) var(--spacing-md);
        margin-top: var(--spacing-lg);
        padding: var(--spacing-md) 0;
        background: var(--bg-page);
        border-top: 1px solid var(--border-default);
      }

      .bar-text {
        font-size: var(--text-sm);
        color: var(--text-secondary);
        overflow-wrap: anywhere;
      }

      .bar-actions {
        display: flex;
        gap: var(--spacing-sm);
      }

      /* ── preview ── */
      .preview-toolbar {
        display: flex;
        flex-wrap: wrap;
        gap: var(--spacing-sm) var(--spacing-lg);
        align-items: center;
      }

      .preview-toolbar select {
        width: auto;
        min-width: 7rem;
      }

      /* One width at 1024: the phone a client's users most likely hold. */
      @media (max-width: 1359.98px) {
        .width-group {
          display: none;
        }
      }

      .render-error {
        margin: 0;
        padding: var(--spacing-sm) var(--spacing-md);
        color: var(--danger-text);
        background: var(--danger-subtle);
        font-size: var(--text-sm);
      }

      .part-title {
        margin: 0 0 var(--spacing-xs);
        font-size: var(--text-base);
        font-weight: 700;
        color: var(--text-primary);
      }

      .part-rule {
        border-top: 1px solid var(--border-default);
      }

      .var-rows {
        display: grid;
        gap: var(--spacing-md);
        margin: 0 0 var(--spacing-sm);
        padding: 0;
        list-style: none;
      }

      .var-line {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: var(--spacing-sm);
      }

      .var-edit {
        margin-top: var(--spacing-sm);
      }

      .var-split {
        flex-wrap: wrap;
      }

      .scheme-pair {
        display: flex;
        align-items: center;
        gap: var(--spacing-sm);
      }

      .var-split .value-input {
        width: 7rem;
        flex: none;
      }

      .scheme-tag {
        flex: none;
        color: var(--text-secondary);
        font-size: var(--text-sm);
      }

      .same-toggle {
        display: inline-flex;
        align-items: center;
        gap: var(--spacing-xs);
        color: var(--text-secondary);
        font-size: var(--text-sm);
        cursor: pointer;
      }

      .var-default code {
        font-family: var(--font-mono);
        color: var(--text-primary);
        overflow-wrap: anywhere;
      }

      .value-wide {
        max-width: 24rem;
      }

      .var-name {
        width: 11rem;
      }

      .var-value {
        display: flex;
        flex: 1;
        align-items: center;
        gap: var(--spacing-sm);
        min-width: 11rem;
      }

      .value-input {
        flex: 1;
        min-width: 0;
        max-width: 14rem;
      }

      .color-input {
        flex: none;
        width: 2.5rem;
        height: 2.25rem;
        padding: 0;
        border: 1.5px solid var(--border-input);
        border-radius: var(--radius-md);
        background: var(--field);
      }

      .unit {
        color: var(--text-secondary);
        font-size: var(--text-sm);
      }

      .var-help {
        margin-top: var(--spacing-xs);
        font-size: var(--text-sm);
        color: var(--text-secondary);
      }

      .tokens-title {
        margin: var(--spacing-md) 0 var(--spacing-xs);
        font-weight: 600;
      }

      .tokens {
        display: grid;
        grid-template-columns: repeat(auto-fill, minmax(15rem, 1fr));
        gap: var(--spacing-xs) var(--spacing-md);
        margin: 0;
        padding: 0;
        list-style: none;
        font-size: var(--text-sm);
        color: var(--text-secondary);
      }

      .tokens li {
        display: flex;
        flex-wrap: wrap;
        gap: 0 var(--spacing-sm);
        align-items: baseline;
      }

      .tokens code {
        font-family: var(--font-mono);
        color: var(--text-primary);
      }

      .field-label {
        display: block;
        margin-bottom: var(--spacing-sm);
        font-size: var(--text-xs);
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.08em;
        color: var(--text-secondary);
      }

      .mono {
        font-family: var(--font-mono);
      }
    `,
  ];

  private get defaultBase(): string {
    return this.presets.find(p => p.id === 'versola')?.id ?? this.presets[0]?.id ?? '';
  }

  willUpdate(changed: PropertyValues) {
    if (changed.has('theme') && this.theme) {
      this.editId = this.theme.id;
      this.editCss = this.theme.css;
      this.scope = this.theme.tenantId ? 'tenant' : 'global';
      this.cssOnly = !this.isNew && !this.theme.tokens;
      this.cssOpen = this.editCss.trim() !== '';
      this.variableRows = Object.entries(this.theme.tokens?.variables ?? {}).map(([name, value]) => this.rowOf(name, value));
      this.base = this.cssOnly ? '' : this.theme.tokens?.base ?? this.defaultBase;
      this.overrides = { ...(this.theme.tokens?.overrides ?? {}) };
      this.brandInvalid = false;
      this.submitted = false;
      this.error = '';
      this.saved = { base: this.base, overrides: { ...this.overrides }, variables: this.variablesMap, css: this.editCss };
      this.scheduleRender();
    } else if (changed.has('presets') && this.theme && !this.cssOnly) {
      // The built-in themes arrived after the theme was opened: pick the default base.
      if (this.base === '' || !this.basePreset) this.base = this.defaultBase;
      this.saved = { ...this.saved, base: this.isNew ? this.base : this.saved.base };
      this.scheduleRender();
    }
    if (changed.has('forms') || changed.has('previews')) {
      if (!this.previewFormId || !this.previewable.some(f => f.id === this.previewFormId)) {
        this.previewFormId = this.previewable.find(f => f.id === 'credential')?.id ?? this.previewable[0]?.id ?? '';
      }
    }
  }

  disconnectedCallback() {
    clearTimeout(this.renderTimer);
    super.disconnectedCallback();
  }

  // ── data ────────────────────────────────────────────────────────────────

  private get basePreset(): ThemePreset | undefined {
    return this.presets.find(p => p.id === this.base);
  }

  /** Every token with its value: the base's, with this theme's overrides laid over it. */
  private get resolved(): ResolvedThemeTokens | undefined {
    const base = this.basePreset?.tokens;
    if (!base) return undefined;
    return {
      brand: this.overrides.brand ?? base.brand,
      shape: this.overrides.shape ?? base.shape,
      surface: this.overrides.surface ?? base.surface,
      mode: this.overrides.mode ?? base.mode,
      background: this.overrides.background ?? base.background,
    };
  }

  /** The active version of each form, which is what a preview renders. */
  private get previewable(): FormRecord[] {
    return this.forms.filter(f => f.active && f.jsCompiled);
  }

  private get unsaved(): string[] {
    return unsavedNames(this.saved, { base: this.base, overrides: this.overrides, variables: this.variablesMap, css: this.editCss });
  }

  private rowOf(name: string, value: VariableValue): VariableRow {
    return typeof value === 'string'
      ? { key: this.rowKey++, name, value, light: value, dark: value, split: false }
      : { key: this.rowKey++, name, value: value.light, light: value.light, dark: value.dark, split: true };
  }

  /** What a row writes: one value, or a light and a dark one for a pair token that is split. */
  private valueOfRow(row: VariableRow): VariableValue {
    return row.split ? trimmed({ light: row.light, dark: row.dark }) : row.value.trim();
  }

  /** The rows as the map central stores; a row without a name is not one yet. */
  private get variablesMap(): Record<string, VariableValue> {
    return Object.fromEntries(this.variableRows.filter(row => row.name !== '').map(row => [row.name, this.valueOfRow(row)]));
  }

  /** What each row's value is refused for, by row key. */
  private get rowProblems(): Map<number, string> {
    const problem = (row: VariableRow) => {
      const known = variableByName(this.variableCatalog, row.name);
      return known ? valueProblem(known, this.valueOfRow(row)) : 'This token is not in the list central serves.';
    };
    return new Map(this.variableRows.filter(row => row.name !== '').map((row): [number, string] => [row.key, problem(row)]).filter(([, text]) => text !== ''));
  }

  /** The rows the preview may send: those central would not refuse. */
  private get renderableVariables(): Record<string, VariableValue> {
    const problems = this.rowProblems;
    return Object.fromEntries(this.variableRows.filter(row => row.name !== '' && !problems.has(row.key)).map(row => [row.name, this.valueOfRow(row)]));
  }

  private get dirty(): boolean {
    return this.isNew ? this.editId.trim() !== '' || this.unsaved.length > 0 : this.unsaved.length > 0;
  }

  private onOverridesChange(change: OverridesChange) {
    this.overrides = change.overrides;
    this.brandInvalid = change.brandInvalid;
    this.scheduleRender();
  }

  private get template(): ThemeTemplate | undefined {
    return this.cssOnly ? templateOf(this.editCss, this.templates) : undefined;
  }

  /** The CSS holds something written by hand, which a look that replaces it would lose. */
  private get ownCss(): boolean {
    return this.editCss.trim() !== '' && !isTemplateCss(this.editCss, this.templates);
  }

  /** The theme becomes a copy of a ready-made look: its CSS and nothing else. */
  private async pickTemplate(template: ThemeTemplate) {
    const name = template.title.en ?? template.id;
    const lost = [
      ...(this.ownCss ? ['your CSS'] : []),
      ...(overrideKeys(this.overrides).length > 0 ? ['the overrides'] : []),
      ...(this.variableRows.length > 0 ? ['the token overrides'] : []),
    ];
    if (lost.length > 0 && !await confirmDestructiveAction({
      title: `Use ${name}`,
      message: `${name} is a finished look, so it replaces ${joinNames(lost)}. Nothing is stored until you save.`,
      confirmLabel: 'Replace',
    })) return;
    this.cssOnly = true;
    this.base = '';
    this.overrides = {};
    this.brandInvalid = false;
    this.variableRows = [];
    this.editCss = template.css;
    this.cssOpen = true;
    this.scheduleRender();
  }

  private async pickBase(id: string) {
    if (this.cssOnly) {
      // A look's CSS is a whole page and would paint over the base, so it goes; a stylesheet of the operator's own stays on top.
      const template = this.template;
      if (template) {
        if (this.ownCss && !await confirmDestructiveAction({
          title: 'Use a base theme',
          message: `Your changes to the CSS of ${template.title.en ?? template.id} go with it. Nothing is stored until you save.`,
          confirmLabel: 'Replace',
        })) return;
        this.editCss = '';
        this.cssOpen = false;
      }
      this.cssOnly = false;
    }
    this.base = id;
    // As in setOverride: an override equal to the new base's value is no override, so the theme follows that base.
    const values = this.basePreset?.tokens;
    if (values) {
      const next: ThemeOverrides = { ...this.overrides };
      for (const key of Object.keys(next) as Array<keyof ThemeOverrides>) if (next[key] === values[key]) delete next[key];
      this.overrides = next;
    }
    this.scheduleRender();
  }

  private clearOverrides() {
    this.overrides = {};
    this.brandInvalid = false;
    this.renderRoot.querySelector<VersolaThemeTokenControls>('versola-theme-token-controls')?.clearBrandText();
    this.scheduleRender();
  }

  /** The scheme the preview shows now: the theme's own when it fixes one, else the Light / Dark switch's. */
  private get shownScheme(): 'light' | 'dark' {
    const mode = this.resolved?.mode ?? 'auto';
    return mode === 'light' || mode === 'dark' ? mode : this.previewDark ? 'dark' : 'light';
  }

  private scheduleRender() {
    clearTimeout(this.renderTimer);
    // Any request still in flight is for an older state of the editor; its answer must not be applied.
    this.renderSeq++;
    // A fixed scheme has no dark preview to switch on.
    if ((this.resolved?.mode ?? 'auto') !== 'auto') this.previewDark = false;
    if (!this.base && !this.cssOnly) {
      this.renderedCss = this.editCss;
      this.renderError = '';
      this.rendering = false;
      return;
    }
    this.rendering = true;
    this.renderTimer = setTimeout(() => void this.renderNow(), 200);
  }

  private async renderNow() {
    const seq = this.renderSeq;
    try {
      const tokens = this.cssOnly ? null : { base: this.base, overrides: this.overrides, ...(Object.keys(this.renderableVariables).length > 0 ? { variables: this.renderableVariables } : {}) };
      const rendered = await renderTheme(tokens, this.editCss);
      if (seq !== this.renderSeq) return;
      this.renderedCss = rendered.css;
      this.renderError = '';
      this.rendering = false;
    } catch (error) {
      if (seq !== this.renderSeq) return;
      // The preview keeps the last stylesheet that rendered; it is shown as out of date next to the reason.
      this.renderError = error instanceof Error ? error.message : 'Could not render the theme';
      this.rendering = false;
    }
  }

  // ── actions ─────────────────────────────────────────────────────────────

  private get idError(): string {
    if (!this.isNew) return '';
    const id = this.editId.trim();
    if (!id) return this.submitted ? 'A theme ID is required.' : '';
    return '';
  }

  private get canSave(): boolean {
    return this.editId.trim().length > 0 && !this.brandInvalid && this.rowProblems.size === 0 && (this.cssOnly ? this.editCss.trim() !== '' : this.base !== '') && this.dirty;
  }

  private async save() {
    if (this.saving) return;
    this.submitted = true;
    if (!this.canSave) return;
    this.saving = true;
    this.error = '';
    try {
      const tenantId = this.isNew ? (this.scope === 'tenant' ? this.tenantId : null) : this.theme.tenantId;
      const variables = this.variablesMap;
      const tokens = { base: this.base, ...(overrideKeys(this.overrides).length > 0 ? { overrides: this.overrides } : {}), ...(Object.keys(variables).length > 0 ? { variables } : {}) };
      const record: ThemeRecord = { id: this.editId.trim(), css: this.editCss, tenantId, ...(this.cssOnly ? {} : { tokens }) };
      if (this.isNew) await createTheme(record);
      else await updateTheme(record);
      this.saved = { base: this.base, overrides: { ...this.overrides }, variables, css: this.editCss };
      this.dispatchEvent(new CustomEvent<ThemeSaved>('theme-saved', { detail: { theme: record, created: this.isNew }, bubbles: true, composed: true }));
    } catch (error) {
      this.error = error instanceof Error ? error.message : 'Save failed';
    } finally {
      this.saving = false;
    }
  }

  private async leave() {
    if (this.dirty && !await confirmDiscardDraft()) return;
    dispatchRecordRoute(this, { id: null, edit: null, create: false, layout: null });
  }

  private async deleteTheme() {
    const id = this.theme.id;
    const confirmed = await confirmDestructiveAction({
      title: 'Delete theme',
      messagePrefix: 'Delete theme ',
      messageSubject: id,
      messageSuffix: '? No client uses it. This can\'t be undone.',
      confirmLabel: 'Delete',
    });
    if (!confirmed) return;
    this.error = '';
    try {
      await deleteThemeRequest(id);
      this.dispatchEvent(new CustomEvent('theme-deleted', { detail: { id }, bubbles: true, composed: true }));
    } catch (error) {
      this.error = error instanceof Error ? `Could not delete ${id}: ${error.message}` : `Could not delete ${id}`;
    }
  }

  // ── preview ─────────────────────────────────────────────────────────────

  private get previewForm(): FormRecord | undefined {
    return this.previewable.find(f => f.id === this.previewFormId);
  }

  private get scenarios() {
    return this.previews.find(p => p.formId === this.previewFormId)?.scenarios ?? [];
  }

  private previewSrcdoc(): string {
    const form = this.previewForm;
    if (!form) return '';
    // The preview frame follows the operator's own device scheme unless told otherwise, so Light has to be forced too: on a dark
    // device it would otherwise show the dark card. A theme with a fixed scheme keeps it.
    const auto = (this.resolved?.mode ?? 'auto') === 'auto';
    const scheme = auto ? `:root{color-scheme:${this.previewDark ? 'dark' : 'light'}}` : this.previewDark ? ':root{color-scheme:dark}' : '';
    // Until central has answered there is no stylesheet: a frame drawn now would flash unstyled.
    if (this.renderedCss === '') return '';
    return buildPreviewSrcdoc({
      formId: form.id,
      properties: form.properties,
      getValue: prop => (prop.type === 'StringArrayProperty' ? prop.allowedValues : prop.type === 'NumberProperty' ? prop.default : false),
      scenario: pickScenario(this.scenarios, this.previewScenarioId),
      localizations: form.localizations,
      locale: this.locales[0]?.code ?? 'en',
      locales: this.locales.map(l => l.code),
      localeNames: localeNamesOf(this.locales),
      themeCss: `${this.renderedCss}\n${scheme}`,
      style: form.style,
      jsCompiled: form.jsCompiled ?? '',
    });
  }

  // ── rendering ───────────────────────────────────────────────────────────

  private renderBasics(): TemplateResult {
    const idError = this.idError;
    return html`
      <section class="card record-card" aria-label="Basics">
        <div class="record-card-head"><div><h2>Basics</h2><div class="record-card-sub">The ID and the scope are fixed once the theme is created.</div></div></div>
        <div class="card-body">
          <div class="form-group">
            <label for="theme-id">Theme ID *</label>
            <input id="theme-id" type="text" class="compact-input mono ${idError ? 'input-error' : ''}" placeholder="e.g. default" autocomplete="off" spellcheck="false"
              aria-invalid=${idError ? 'true' : 'false'} aria-describedby="theme-id-hint" .value=${this.editId}
              @input=${(e: Event) => { this.editId = (e.target as HTMLInputElement).value.trim(); }} />
            ${idError ? html`<div class="error-message" id="theme-id-hint" role="alert">${idError}</div>` : nothing}
          </div>
          <div class="form-group">
            <label for="theme-scope">Scope</label>
            <select id="theme-scope" class="compact-input" .value=${this.scope} @change=${(e: Event) => { this.scope = (e.target as HTMLSelectElement).value as 'global' | 'tenant'; }}>
              <option value="global" ?selected=${this.scope === 'global'}>Global</option>
              ${this.tenantId ? html`<option value="tenant" ?selected=${this.scope === 'tenant'}>This tenant (${this.tenantId})</option>` : nothing}
            </select>
          </div>
        </div>
      </section>`;
  }

  private renderBase(): TemplateResult {
    const base = this.basePreset;
    const template = this.template;
    const pressed = (on: boolean) => (on ? 'true' : 'false');
    const looks = this.templates.length > 0;
    return html`
      <section class="card record-card" aria-label="Base theme">
        <div class="record-card-head"><div><h2>${looks ? 'Start from' : 'Base theme'}</h2>
          <div class="record-card-sub">${looks
            ? 'A ready-made look, which you change in its CSS, or a base theme in your brand colour, which you change with the controls below.'
            : 'Start from a built-in look; the preview shows it. What you change below is kept as overrides, so switching the base keeps them.'}</div></div></div>
        <div class="card-body">
          ${looks ? html`
            <h3 class="group-label" id="materials-label">Ready-made</h3>
            <div class="materials" role="group" aria-labelledby="materials-label">
              ${this.templates.map(t => {
                const picture = materialPicture(t.id, this.shownScheme);
                return html`
                <button type="button" class="material" aria-pressed=${pressed(template?.id === t.id)} ?disabled=${!this.canManage} @click=${() => void this.pickTemplate(t)}>
                  <span class="material-picture" style=${picture ? `background-image:url("${picture}")` : nothing} aria-hidden="true"></span>${t.title.en ?? t.id}
                </button>`;
              })}
            </div>
            <h3 class="group-label">In your brand colour</h3>` : nothing}
          <div class="seg-control presets" role="group" aria-label="Base theme">
            ${this.presets.map(p => html`
              <button type="button" class="seg-btn ${this.base === p.id ? 'seg-active' : ''}" aria-pressed=${pressed(this.base === p.id)}
                ?disabled=${!this.canManage} @click=${() => void this.pickBase(p.id)}>
                <span class="dot" style=${`background:${p.tokens.brand}`} aria-hidden="true"></span>${p.title.en ?? p.id}
              </button>`)}
          </div>
          ${template ? html`<p class="preset-hint" id="preset-hint">${template.title.en ?? template.id}: ${this.ownCss ? 'with your changes to its CSS. Choose it again to go back to the original.' : 'as it ships.'}</p>` : nothing}
          ${this.cssOnly && !template ? html`<p class="preset-hint" id="css-only-hint">This theme is a stylesheet of your own. Choosing a base theme puts that stylesheet on top of it.</p>` : nothing}
          ${base ? html`<p class="preset-hint" id="preset-hint">${base.title.en ?? base.id}: ${presetHint(base.tokens)}</p>` : nothing}
        </div>
      </section>`;
  }

  private renderLook(): TemplateResult {
    const base = this.basePreset?.tokens;
    if (!base || !this.resolved) return html`${nothing}`;
    const names = overrideKeys(this.overrides).map(tokenLongName);
    const baseTitle = this.basePreset?.title.en ?? this.base;
    return html`
      <section class="card record-card" aria-label="Look">
        <div class="record-card-head">
          <div><h2>Look</h2>
            <div class="record-card-sub">${names.length === 0 ? 'No overrides: this theme is the base theme.' : `Overrides on ${baseTitle}: ${names.join(', ')}.`}</div></div>
          ${names.length > 0 && this.canManage ? html`<div class="head-actions"><button type="button" class="btn btn-secondary btn-sm" @click=${() => this.clearOverrides()}>Clear overrides</button></div>` : nothing}
        </div>
        <div class="card-body">
          <versola-theme-token-controls ruled .base=${base} .overrides=${this.overrides} .scheme=${this.shownScheme}
            @overrides-change=${(e: CustomEvent<OverridesChange>) => this.onOverridesChange(e.detail)}></versola-theme-token-controls>
        </div>
      </section>`;
  }

  private setRow(key: number, change: Partial<VariableRow>) {
    this.variableRows = this.variableRows.map(row => (row.key === key ? { ...row, ...change } : row));
    this.scheduleRender();
  }

  /** A row for a token with its starting value; a pair token starts split, with the two values the forms paint, so adding it changes nothing yet. */
  private rowFor(variable: ThemeVariable): VariableRow {
    const start = variable.start;
    return typeof start === 'string'
      ? { key: this.rowKey++, name: variable.name, value: start, light: start, dark: start, split: false }
      : { key: this.rowKey++, name: variable.name, value: start.light, light: start.light, dark: start.dark, split: variable.pair };
  }

  private addRow() {
    const used = new Set(this.variableRows.map(row => row.name));
    const next = this.variableCatalog.variables.find(variable => !used.has(variable.name));
    if (!next) return;
    this.variableRows = [...this.variableRows, this.rowFor(next)];
    this.scheduleRender();
  }

  private removeRow(key: number) {
    this.variableRows = this.variableRows.filter(row => row.key !== key);
    this.scheduleRender();
  }

  private pickName(row: VariableRow, name: string) {
    const next = variableByName(this.variableCatalog, name);
    const old = variableByName(this.variableCatalog, row.name);
    if (!next) return this.setRow(row.key, { name });
    // A value that fits the old token (same kind, same pair-ness) is kept; otherwise the new token's start replaces it.
    const fits = old !== undefined && old.kind === next.kind && old.pair === next.pair;
    const fresh = this.rowFor(next);
    this.setRow(row.key, fits ? { name } : { name, value: fresh.value, light: fresh.light, dark: fresh.dark, split: fresh.split });
  }

  /** "Same for both": one value for both schemes, or a light and a dark one that begin as that value. */
  private setSame(row: VariableRow, same: boolean) {
    this.setRow(row.key, same ? { split: false, value: row.light } : { split: true, light: row.value, dark: row.value });
  }

  /** The control a value is edited with: a colour picker and its hex, a length in px, or text (a shadow, a weight, a font list, or
   *  anything stored through the API such as `color-mix(...)`). */
  private renderValue(row: VariableRow, field: RowField, label: string, problem: string): TemplateResult {
    const kind = variableByName(this.variableCatalog, row.name)?.kind;
    const value = row[field];
    const describedBy = problem ? `row-problem-${row.key}` : nothing;
    const invalid = problem ? 'true' : 'false';
    const disabled = !this.canManage;
    const set = (next: string) => this.setRow(row.key, { [field]: next } as Partial<VariableRow>);
    if (kind === 'colour' && (isHexColour(value) || value.trim() === '')) {
      return html`
        <input type="color" class="color-input" aria-label=${`${label} colour picker`} .value=${isHexColour(value) ? value : '#000000'} ?disabled=${disabled}
          @input=${(e: Event) => set((e.target as HTMLInputElement).value)} />
        <input type="text" class="compact-input mono value-input" aria-label=${`${label} value`} aria-invalid=${invalid} aria-describedby=${describedBy} spellcheck="false" maxlength="120" .value=${value} ?disabled=${disabled}
          @input=${(e: Event) => set((e.target as HTMLInputElement).value)} />`;
    }
    const px = pixels(value);
    if (kind === 'length' && px !== null) {
      return html`
        <input type="number" min="0" step="1" class="compact-input mono value-input" aria-label=${`${label} value, px`} aria-invalid=${invalid} aria-describedby=${describedBy} .value=${String(px)} ?disabled=${disabled}
          @input=${(e: Event) => set(`${(e.target as HTMLInputElement).value.trim()}px`)} />
        <span class="unit" aria-hidden="true">px</span>`;
    }
    return html`
      <input type="text" class="compact-input mono value-input ${kind === 'shadow' || kind === 'font' ? 'value-wide' : ''}" aria-label=${`${label} value`} aria-invalid=${invalid} aria-describedby=${describedBy} spellcheck="false" maxlength="120" .value=${value} ?disabled=${disabled}
        @input=${(e: Event) => set((e.target as HTMLInputElement).value)} />`;
  }

  private renderValues(row: VariableRow, known: ThemeVariable | undefined, problem: string): TemplateResult {
    if (!row.split) {
      return html`
        <div class="var-value">${this.renderValue(row, 'value', row.name, problem)}</div>
        ${known?.pair ? html`
          <label class="same-toggle"><input type="checkbox" checked ?disabled=${!this.canManage} aria-label=${`${row.name}: same for both schemes`}
            @change=${(e: Event) => this.setSame(row, (e.target as HTMLInputElement).checked)} />Same for both</label>` : nothing}`;
    }
    return html`
      <div class="var-value var-split">
        <div class="scheme-pair"><span class="scheme-tag">Light</span>${this.renderValue(row, 'light', `${row.name} light`, problem)}</div>
        <div class="scheme-pair"><span class="scheme-tag">Dark</span>${this.renderValue(row, 'dark', `${row.name} dark`, problem)}</div>
      </div>
      <label class="same-toggle"><input type="checkbox" ?disabled=${!this.canManage} aria-label=${`${row.name}: same for both schemes`}
        @change=${(e: Event) => this.setSame(row, (e.target as HTMLInputElement).checked)} />Same for both</label>`;
  }

  private renderRow(row: VariableRow): TemplateResult {
    const problems = this.rowProblems;
    const problem = problems.get(row.key) ?? '';
    const taken = new Set(this.variableRows.filter(other => other.key !== row.key).map(other => other.name));
    const catalog = this.variableCatalog;
    const known = variableByName(catalog, row.name);
    return html`
      <li class="var-row">
        <div class="var-line">
          <select class="compact-input mono var-name" aria-label=${`Token for row ${this.variableRows.indexOf(row) + 1}`} aria-describedby=${`var-help-${row.key}`} ?disabled=${!this.canManage}
            @change=${(e: Event) => this.pickName(row, (e.target as HTMLSelectElement).value)}>
            ${known ? nothing : html`<option value=${row.name} selected>${row.name}</option>`}
            ${catalog.groups.map(group => html`
              <optgroup label=${groupTitle(group)}>
                ${catalog.variables.filter(variable => variable.group === group.id).map(variable => html`<option value=${variable.name} ?selected=${variable.name === row.name} ?disabled=${taken.has(variable.name)}>${variable.name}</option>`)}
              </optgroup>`)}
          </select>
          ${this.canManage ? html`<button type="button" class="btn btn-secondary btn-sm" aria-label=${`Remove ${row.name}`} @click=${() => this.removeRow(row.key)}>Remove</button>` : nothing}
        </div>
        <div class="var-help" id=${`var-help-${row.key}`}>${known ? html`${describe(known)}. <span class="var-default">Default <code>${known.default}</code></span>` : 'not in the theming API'}</div>
        <div class="var-line var-edit">${this.renderValues(row, known, problem)}</div>
        ${problem ? html`<div class="error-message" id=${`row-problem-${row.key}`} role="alert">${problem}</div>` : nothing}
      </li>`;
  }

  /** What a rule may target on `:root`: the tokens central lists, and the page background. */
  private get cssTokens(): Array<[string, string]> {
    return [...this.variableCatalog.variables.map((variable): [string, string] => [variable.name, describe(variable)]), [PAGE_BG_VARIABLE.name, PAGE_BG_VARIABLE.description]];
  }

  /** The one card of a theme that is CSS alone: there is no value to override, so the stylesheet is what is edited. */
  private renderCss(): TemplateResult {
    return html`
      <section class="card record-card" aria-label="CSS">
        <div class="record-card-head"><div><h2>CSS</h2>
          <div class="record-card-sub">The whole look of this theme. Apps that use it get it as it is.</div></div></div>
        <div class="card-body">
          <p class="hint" id="custom-css-hint">${this.template
            ? html`<code class="mono">@import "versola:base.css"</code> brings the layout of the forms, and <code class="mono">versola:</code> pictures ship with Versola. For a picture of your own, use its <code class="mono">https://</code> address or a <code class="mono">data:</code> URI.`
            : html`Start it with <code class="mono">@import "versola:base.css";</code> to build on the layout of the forms.`} You are responsible for contrast and small screens.</p>
          <versola-code-editor id="custom-css" language="css" rows="20" label="Custom CSS" ?disabled=${!this.canManage} .value=${this.editCss}
            @code-input=${(e: CustomEvent<{ value: string }>) => { this.editCss = e.detail.value; this.scheduleRender(); }}></versola-code-editor>
        </div>
      </section>`;
  }

  private renderAdvanced(): TemplateResult {
    const open = this.cssOpen || this.editCss.trim() !== '';
    const canAdd = this.canManage && this.variableRows.length < this.variableCatalog.variables.length;
    return html`
      <section class="card record-card" aria-label="Advanced">
        <div class="record-card-head">
          <div><h2>Advanced</h2>
            <div class="record-card-sub">Token overrides, then your own CSS, both after the values above. Later wins: the base theme, the values, token overrides, custom CSS.</div></div>
        </div>
        <div class="card-body">
          <h3 class="part-title">Token overrides</h3>
          <p class="hint">Restyle buttons, the card, fields, text and lines without writing CSS. Each token says what it paints; a colour that differs between schemes takes a light and a dark value.</p>
          ${this.variableRows.length === 0 ? html`<p class="hint" id="no-tokens">None.</p>` : html`<ul class="var-rows" aria-label="Token overrides">${this.variableRows.map(row => this.renderRow(row))}</ul>`}
          ${canAdd ? html`<button type="button" class="btn btn-secondary btn-sm" @click=${() => this.addRow()}>Add token</button>` : nothing}
        </div>
        <div class="card-body part-rule">
          <h3 class="part-title">Custom CSS</h3>
          ${open ? html`
            <p class="hint" id="custom-css-hint">Most things are tokens above: buttons, the card, fields, text, lines and the logo. Write CSS only for what no token does. It is applied after the colours, shape and background above, so your rules win; you are responsible for contrast and small screens.</p>
            <versola-code-editor id="custom-css" language="css" rows="10" label="Custom CSS" ?disabled=${!this.canManage} .value=${this.editCss}
              @code-input=${(e: CustomEvent<{ value: string }>) => { this.editCss = e.detail.value; this.scheduleRender(); }}></versola-code-editor>
            <p class="hint tokens-title">Variables a rule may set or read</p>
            <ul class="tokens" aria-label="Variables a rule may target">
              ${this.cssTokens.map(([name, text]) => html`<li><code>${name}</code><span>${text}</span></li>`)}
            </ul>` : html`
            <p class="hint">None. The last resort: your own rules on top of everything above, for what no token covers.</p>
            ${this.canManage ? html`<button type="button" class="btn btn-secondary btn-sm" aria-expanded="false" @click=${() => { this.cssOpen = true; }}>Add custom CSS</button>` : nothing}`}
        </div>
      </section>`;
  }

  private get deleteReason(): string {
    if (this.theme.id === 'default') return 'The default theme is the fallback for clients that name none, so it cannot be deleted.';
    if (this.usedBy.length > 0) return `Used by ${joinNames(this.usedBy)}. Move ${this.usedBy.length === 1 ? 'it' : 'them'} to another theme first.`;
    return '';
  }

  private renderPreview(): TemplateResult {
    const forms = this.previewable;
    const scenarios = this.scenarios;
    const blocked = (this.resolved?.mode ?? 'auto') !== 'auto';
    return html`
      <versola-preview-pane heading="Preview" ?busy=${this.rendering} ?stale=${!!this.renderError} .logicalWidth=${this.previewWidth} .logicalHeight=${600}>
        <div class="preview-toolbar" slot="toolbar">
          ${forms.length === 0 ? html`<span class="hint" style="margin:0">No form has an active version to preview yet.</span>` : html`
            <div class="ctrl-group">
              <label class="ctrl-label" for="preview-form">Form</label>
              <select id="preview-form" @change=${(e: Event) => { this.previewFormId = (e.target as HTMLSelectElement).value; this.previewScenarioId = ''; }}>
                ${forms.map(f => html`<option value=${f.id} ?selected=${f.id === this.previewFormId}>${f.id}</option>`)}
              </select>
            </div>
            ${renderScenarioControl(scenarios, pickScenario(scenarios, this.previewScenarioId)?.id ?? '', id => { this.previewScenarioId = id; })}
            <div class="ctrl-group width-group">
              <span class="ctrl-label">Width</span>
              <div class="seg-control" role="group" aria-label="Preview width">
                ${[['Mobile', 390], ['Desktop', 1000]].map(([label, width]) => html`
                  <button type="button" class="seg-btn ${this.previewWidth === width ? 'seg-active' : ''}" aria-pressed=${this.previewWidth === width ? 'true' : 'false'}
                    @click=${() => { this.previewWidth = width as number; }}>${label}</button>`)}
              </div>
            </div>
            <div class="ctrl-group">
              <span class="ctrl-label">Scheme</span>
              <div class="seg-control" role="group" aria-label="Preview scheme">
                <button type="button" class="seg-btn ${!this.previewDark ? 'seg-active' : ''}" aria-pressed=${!this.previewDark ? 'true' : 'false'} @click=${() => { this.previewDark = false; }}>Light</button>
                <button type="button" class="seg-btn ${this.previewDark ? 'seg-active' : ''}" aria-pressed=${this.previewDark ? 'true' : 'false'} ?disabled=${blocked}
                  @click=${() => { this.previewDark = true; }}>Dark</button>
              </div>
            </div>`}
        </div>
        ${this.renderError ? html`<p class="render-error" role="alert">${this.renderError}. The preview shows the last version that rendered.</p>` : nothing}
        ${forms.length === 0 ? nothing : html`<iframe class="preview-iframe" title="Preview" .srcdoc=${this.previewSrcdoc()} sandbox=${PREVIEW_SANDBOX}></iframe>`}
        <div slot="note">Rendered by central from the values and the custom CSS as you change them. The width is the phone a client's users most likely hold.</div>
      </versola-preview-pane>`;
  }

  private renderMeta(): TemplateResult {
    const rest = this.usedBy.slice(2);
    return html`
      ${Object.keys(this.theme.tokens?.variables ?? {}).length > 0 ? html`<span class="chip">Token overrides</span>` : nothing}
      ${this.theme.css.trim() !== '' ? html`<span class="chip">Custom CSS</span>` : nothing}
      <span class="chip">${this.theme.tenantId ? 'This tenant' : 'Global'}</span>
      ${this.usedBy.length === 0 ? html`<span class="chip">No clients</span>` : html`
        <span class="muted">Used by</span>
        <span class="tag-list">${this.usedBy.slice(0, 2).map(id => html`<span class="tag" title=${id}>${id}</span>`)}${rest.length ? html`<span class="chip more" title=${rest.join(', ')}>+${rest.length}</span>` : nothing}</span>`}
    `;
  }

  render() {
    const unsaved = this.unsaved;
    return html`
      ${this.isNew ? html`
        <div class="new-head"><div class="form-header-lead"><versola-nav-toggle></versola-nav-toggle><h1 class="form-title">Create theme</h1></div></div>` : html`
        <versola-record-header .crumbs=${[{ label: 'Themes', onSelect: () => void this.leave() }, { label: this.theme.id }]}
          .heading=${this.theme.id} .recordId=${this.theme.id} idLabel="theme ID" idAsTitle .meta=${this.renderMeta()}></versola-record-header>`}

      ${this.notice ? html`<div class="banner ok" role="status"><div class="banner-text"><div class="banner-title">${statusIcon('check')}${this.notice === 'created' ? 'Theme created' : 'Theme saved'}</div></div></div>` : nothing}
      ${this.error ? html`<div class="banner warn" role="alert"><div class="banner-text"><div class="banner-title">${statusIcon('alert')}Something went wrong</div><div>${this.error}</div></div>
        <button type="button" class="btn btn-secondary btn-sm" @click=${() => { this.error = ''; }}>Dismiss</button></div>` : nothing}

      <div class="layout">
        <div class="controls">
          ${this.isNew ? this.renderBasics() : nothing}
          ${this.renderBase()}${this.cssOnly ? this.renderCss() : html`${this.renderLook()}${this.renderAdvanced()}`}
          ${!this.isNew && this.canManage ? html`
            <versola-danger-card heading="Delete theme" text="Clients that use a theme must be moved to another one before it can go."
              actionLabel="Delete theme" .actionAriaLabel=${`Delete theme ${this.theme.id}`} .disabledReason=${this.deleteReason}
              @action=${() => void this.deleteTheme()}></versola-danger-card>` : nothing}
        </div>
        ${this.renderPreview()}
      </div>

      ${this.canManage ? html`
        <div class="bar">
          <div class="bar-text" role="status">${this.isNew ? (unsaved.length ? `New theme: ${unsaved.join(', ')}` : 'New theme') : unsaved.length ? `Unsaved: ${unsaved.join(', ')}` : 'No unsaved changes'}</div>
          <div class="bar-actions">
            <button type="button" class="btn btn-secondary" ?disabled=${this.saving} @click=${() => void this.leave()}>Cancel</button>
            <button type="button" class="btn btn-primary" ?disabled=${this.saving || !this.canSave} @click=${() => void this.save()}>${this.saving ? 'Saving…' : this.isNew ? 'Create theme' : 'Save theme'}</button>
          </div>
        </div>` : nothing}
    `;
  }
}

declare global {
  interface HTMLElementTagNameMap {
    'versola-theme-record': VersolaThemeRecord;
  }
}
