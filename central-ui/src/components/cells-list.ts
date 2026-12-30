import { LitElement, html, css, nothing } from 'lit';
import { customElement, property, query, state } from 'lit/decorators.js';
import { theme } from '../styles/theme';
import { bannerStyles, buttonStyles, cardStyles, chipStyles, editorStyles, formStyles, iconButtonStyles, recordStyles, tagStyles } from '../styles/components';
import type { Cell, CellRebalance, CellRetirement, CellState, CellStatus, Edge, Partition, Region, RetiredCell } from '../types';
import { cancelCellRetirement, createCell, createRegion, deleteCell, deleteRegion, fetchCellRebalances, fetchEdges, fetchTopology, releaseRetiredCell, rotateCellHandoffKey, setEdgeRegion, startCellRebalance, stopCellRebalance, updateCell } from '../utils/central-api';
import { confirmDestructiveAction } from '../utils/confirm-dialog';
import { auditHistoryWarning, auditRefusalText, auditUsersText, holdsAuditHistory } from '../utils/cell-audit';
import { formatDateTime, formatWithOffset, localZone } from '../utils/date-format';
import { copyToClipboard } from '../utils/helpers';
import { MAKE_KEY_HINT, NO_HANDOFF_KEY_TEXT, REPLACE_KEY_HINT, handoffKeyText, keyReplacedText, replaceKeyDialog } from '../utils/handoff-key';
import { EMPTY_RECORD_ROUTE, dispatchRecordRoute, type RecordRoute } from '../utils/record-route';
import { confirmDiscardDraft } from '../utils/draft-guard';
import { statusIcon } from './status-icon';
import type { DataTableColumn, RowMenuItem, VersolaDataTable } from './data-table';
import './cell-limits';
import './content-header';
import './danger-card';
import './data-table';
import './empty-state';
import './error-card';
import './filter-bar';
import './loading-cards';
import './record-card';
import type { VersolaRecordCard } from './record-card';
import './record-header';
import './side-panel';
import { ID_RULE, PUBLIC_KEYS_HINT, addressError, certificatesOf, parsePublicKeys, publicKeysText, validId } from '../utils/topology-input';
import type { ApiError } from '../utils/central-api';
import { heirCandidates, retirementFailureText, retirementPercent, retirementProgressText, retirementRefusalText } from '../utils/retirement';
import { moveRateText, placementRisks, rebalanceCountError, rebalanceRefusalText, rebalanceTargets, settingsText, timeLeftCappedText, timeLeftText } from '../utils/rebalance';
import { moveBlockersText } from '../utils/user-moves';
import { heldUsersSentence, heldUsersText, usersEstimated, usersLeft } from '../utils/capped-users';
import { heldRetiredCells, releaseBlock, releaseDialogText, releaseFailureText, releasing } from '../utils/retired-cells';
import './user-moves-list';

type CellFilter = 'all' | CellState;
type CellGroup = 'placement' | 'addresses' | 'keys';

/** What each state means for new users; a cell in any state still serves the users it holds. */
const STATES: Array<{ id: CellState; label: string; text: string }> = [
  { id: 'open', label: 'Open', text: 'New users are placed here, by the weight among the open cells of the deployment.' },
  { id: 'closed', label: 'Closed', text: 'No new users. The users the cell holds are served as before.' },
  { id: 'draining', label: 'Draining', text: 'No new users, and the users it holds are being moved to other cells.' },
];


/** How often the progress of a running rebalance is read again. */
const REBALANCE_POLL_MS = 5000;

type DeleteRefusal = { kind: 'users' | 'move' | 'tokens' | 'other'; message: string; tokens: number | null };

/** Which refusal of `DELETE /configuration/cells` this is, from the text central answers with (all of them are `409`). */
function deleteRefusal(error: unknown): DeleteRefusal {
  const text = (error as ApiError | undefined)?.bodyText ?? (error instanceof Error ? error.message : '');
  const status = (error as ApiError | undefined)?.status;
  const fallback = error instanceof Error ? error.message : 'Failed to delete the cell';
  if (status !== 409) return { kind: 'other', message: fallback, tokens: null };
  const held = /still holds (\d+) user/.exec(text);
  if (held) {
    return { kind: 'users', tokens: null, message: `The cell still holds ${held[1]} user(s) in the directory. Move them out first: open a user and choose Move to another cell, or set the cell to Draining. If the cell is gone for good, delete it as lost.` };
  }
  if (/move of a user that is not finished/.test(text)) {
    return { kind: 'move', tokens: null, message: 'A move from or to this cell is not finished. Wait until it is done or has failed (see User moves below).' };
  }
  if (/force=true/.test(text)) {
    const count = /answers for (\d+) refresh token/.exec(text);
    return { kind: 'tokens', tokens: count ? Number(count[1]) : null, message: text };
  }
  return { kind: 'other', message: fallback, tokens: null };
}

/**
 * Cells and regions: the table of every cell and, for the one selected, the side panel with its placement (state and
 * weight), its addresses and pinned certificates, the Fixed group (the ID and the region) and the danger card; below the
 * table, the regions with the cells and the edge sites in each. Everything shown comes from `GET /configuration/topology`
 * and `GET /configuration/edges`: the screen is the registry the edges read their cells from.
 */
@customElement('versola-cells-list')
export class VersolaCellsList extends LitElement {
  @property({ type: Boolean }) canManage = false;
  /** `users:manage`: what a parked move is resolved with (`POST /users/moves/resolve`). */
  @property({ type: Boolean }) canManageUsers = false;
  /** `antifraud:read` and `antifraud:operate`: the limits of a cell (see `versola-cell-limits`). */
  @property({ type: Boolean }) canReadLimits = false;
  @property({ type: Boolean }) canOperateLimits = false;
  @property({ attribute: false }) route: RecordRoute = EMPTY_RECORD_ROUTE;

  @state() private cells: CellStatus[] = [];
  @state() private regions: Region[] = [];
  @state() private partitions: Partition[] = [];
  /** The deleted cells (`retiredCells` of the topology); the list below the table shows those that still hold users. */
  @state() private retired: RetiredCell[] = [];
  /** The deleted cell whose release is being ordered: a second click sends nothing until the answer. */
  @state() private releasingCell: string | null = null;
  /** What the last order of a release came to, shown above the list of deleted cells. */
  @state() private releaseFeedback: { kind: 'ok' | 'error'; text: string } | null = null;
  @state() private edges: Edge[] = [];
  @state() private searchQuery = '';
  @state() private filter: CellFilter = 'all';
  @state() private isLoading = false;
  @state() private errorMessage = '';
  @state() private actionError = '';
  @state() private formError = '';
  @state() private isSaving = false;
  @state() private submitted = false;
  @state() private draftId = '';
  @state() private draftRegionId = '';
  @state() private draftState: CellState = 'closed';
  @state() private draftWeight = '100';
  @state() private draftInternalUrl = '';
  @state() private draftServiceUrl = '';
  @state() private draftMtlsUrl = '';
  @state() private draftCertificates = '';
  @state() private draftPublicKeys = '';
  @state() private draftPartitionId = '';
  @state() private draftSites: string[] = [];
  @state() private rebalances: CellRebalance[] = [];
  /** The cell the "Move users out" dialog is open for. */
  @state() private rebalanceFrom: CellStatus | null = null;
  @state() private rebalanceCount = '';
  @state() private rebalanceTarget = '';
  @state() private rebalanceError = '';
  /** The failed moves out of a cell, which the moves list below shows once the operator follows the link of the users a cell cannot move. */
  @state() private movesFocus?: { cell: string; phase?: 'failed' };
  @state() private rebalanceSubmitted = false;
  @state() private isRebalancing = false;
  /** The cell the delete dialog is open for (a cell with another cell of its partition to hand its answers to). */
  @state() private deleteFor: CellStatus | null = null;
  @state() private deleteHeir = '';
  @state() private deleteForce = false;
  /** The operator confirmed that the audit history of the users that moved out of the cell is deleted with it. */
  @state() private deleteAudit = false;
  @state() private deleteError = '';
  @state() private isDeleting = false;
  /** The cell whose handoff key is being replaced: the button is disabled and a second click sends nothing until the answer. */
  @state() private replacingKeyOf: string | null = null;
  /** What the last replacement of a handoff key came to, shown in the card of that cell. */
  @state() private keyFeedback: { cellId: string; kind: 'ok' | 'error'; text: string } | null = null;
  private pollTimer: ReturnType<typeof setInterval> | undefined;
  @query('versola-data-table') private table?: VersolaDataTable<CellStatus>;
  private draftKey = '';
  private draftBaseline = '';

  static styles = [
    theme,
    buttonStyles,
    cardStyles,
    chipStyles,
    tagStyles,
    bannerStyles,
    formStyles,
    editorStyles,
    iconButtonStyles,
    recordStyles,
    css`
      :host {
        display: block;
      }

      .list-toolbar {
        display: flex;
        flex-wrap: wrap;
        gap: var(--spacing-md);
        align-items: center;
        margin-bottom: var(--spacing-lg);
      }

      .search-input {
        flex: 1 1 14rem;
        max-width: 28rem;
        min-width: 0;
      }

      .muted {
        color: var(--text-secondary);
      }

      .mono {
        font-family: var(--font-mono);
        font-size: var(--text-sm);
        overflow-wrap: anywhere;
      }

      .record-page .record-card,
      .regions {
        margin-bottom: var(--spacing-md);
      }

      .regions {
        margin-top: var(--spacing-xl);
      }

      .retired {
        margin-top: var(--spacing-xl);
      }

      .retired h2 {
        margin: 0 0 var(--spacing-xs);
        font-size: var(--text-lg);
      }

      .retired .sub {
        margin: 0 0 var(--spacing-md);
        color: var(--text-secondary);
      }

      .retired .banner {
        margin-bottom: var(--spacing-md);
      }

      .region-actions {
        display: flex;
        flex-wrap: wrap;
        gap: var(--spacing-sm);
      }

      .drain-warning {
        margin-bottom: var(--spacing-md);
      }

      .check-list {
        display: grid;
        gap: var(--spacing-sm);
      }

      /* A row of the list is a label for its checkbox, not a field caption: the form's caption style does not apply. */
      .check-row {
        display: flex;
        align-items: center;
        gap: var(--spacing-sm);
        min-height: 24px;
        margin: 0;
        font-weight: 400;
        letter-spacing: normal;
        text-transform: none;
        color: var(--text-primary);
      }

      dialog.modal {
        width: min(100% - 2rem, 28rem);
        box-sizing: border-box;
        padding: var(--spacing-xl);
        border: 1px solid var(--border-default);
        border-radius: var(--radius-lg);
        background: var(--surface);
        color: var(--text-primary);
        box-shadow: var(--shadow-card);
      }

      dialog.modal::backdrop {
        background: var(--backdrop);
      }

      dialog.modal h2 {
        margin: 0 0 var(--spacing-md);
        font-size: var(--text-lg);
      }

      dialog.modal .lead {
        margin: 0 0 var(--spacing-lg);
        font-size: var(--text-base);
        color: var(--text-secondary);
      }

      dialog.modal .modal-actions {
        display: flex;
        justify-content: flex-end;
        gap: var(--spacing-sm);
        margin-top: var(--spacing-lg);
      }

      /* A banner inside a card sits inside the card's own spacing, not flush on its border. */
      .record-card > .banner {
        margin: var(--spacing-md) var(--spacing-lg);
      }

      .key-id {
        overflow-wrap: anywhere;
        word-break: break-all;
      }

      .progress-actions {
        display: flex;
        flex-wrap: wrap;
        gap: var(--spacing-sm);
      }

      textarea.compact-input {
        min-height: 9rem;
        font-family: var(--font-mono);
        font-size: var(--text-sm);
      }
    `,
  ];

  connectedCallback() {
    super.connectedCallback();
    void this.loadData();
    // Moving users out takes a while: the progress of a running one is read again every few seconds.
    this.pollTimer = setInterval(() => { void this.refreshRebalances(); void this.refreshRetirements(); }, REBALANCE_POLL_MS);
  }

  disconnectedCallback() {
    clearInterval(this.pollTimer);
    super.disconnectedCallback();
  }

  /** A dialog is modal (Esc, focus trap, backdrop): the native element does that once it is shown. */
  protected firstUpdated() {
    this.showDialogs();
  }

  private showDialogs() {
    for (const dialog of this.renderRoot.querySelectorAll<HTMLDialogElement>('dialog.modal:not([open])')) dialog.showModal();
  }

  willUpdate(changed: Map<string, unknown>) {
    // What the last replacement of a key came to belongs to the panel it was made in: closing it, or opening another cell, clears it.
    if (changed.has('route') && this.keyFeedback && this.route.id !== this.keyFeedback.cellId) this.keyFeedback = null;
  }

  updated(changed: Map<string, unknown>) {
    this.showDialogs();
    const dataChanged = changed.has('cells') || changed.has('regions') || changed.has('partitions') || changed.has('edges');
    if (changed.has('route') || dataChanged) {
      const mode = this.editorMode;
      const draftKey = mode === 'view' ? '' : `${mode}:${this.route.id ?? ''}:${this.route.edit ?? ''}`;
      if (draftKey !== this.draftKey) {
        this.draftKey = draftKey;
        if (mode !== 'view') this.resetDraft();
      } else if (mode !== 'view' && dataChanged && this.draftSnapshot === this.draftBaseline) {
        // The editor was opened before the topology arrived (a reload on a create link): an untouched draft is built again
        // from what is known now, so the region and partition it shows are the ones it submits.
        this.resetDraft();
      }
    }
  }

  private async loadData() {
    this.isLoading = true;
    this.errorMessage = '';
    try {
      let edgesFailed = false;
      const [topology, edges, rebalances] = await Promise.all([
        fetchTopology(),
        fetchEdges().catch(() => {
          edgesFailed = true;
          return [] as Edge[];
        }),
        // Not needed to read the cells: a failure only hides the progress of moving users out.
        fetchCellRebalances().catch(() => [] as CellRebalance[]),
      ]);
      if (edgesFailed) this.actionError = 'The edge sites could not be loaded, so they cannot be edited until the page is reloaded.';
      this.cells = topology.cells;
      this.retired = topology.retiredCells ?? [];
      this.regions = topology.regions;
      this.partitions = topology.partitions;
      this.edges = edges;
      this.rebalances = rebalances;
    } catch (error) {
      this.errorMessage = error instanceof Error ? error.message : 'Failed to load cells';
      this.cells = [];
      this.retired = [];
      this.regions = [];
      this.partitions = [];
      this.edges = [];
      this.rebalances = [];
    } finally {
      this.isLoading = false;
    }
  }

  /** The progress of the rebalances, while one is running; when one has ended the users it moved are counted again. */
  private async refreshRebalances() {
    if (!this.rebalances.some(rebalance => rebalance.state === 'running')) return;
    try {
      const next = await fetchCellRebalances();
      const ended = this.rebalances.some(before => before.state === 'running' && next.find(rebalance => rebalance.id === before.id)?.state !== 'running');
      this.rebalances = next;
      if (ended) await this.reloadTopology();
    } catch { /* the next read tries again; what is shown stays */ }
  }

  /** A retirement that is under way is read again: its progress, a failure, and its end (the cell is gone from the topology). */
  private async refreshRetirements() {
    // A release that was ordered goes on in central; the users it still holds go down to 0 on the following reads, and the row goes with the last.
    if (!this.cells.some(cell => cell.retirement) && !this.retired.some(releasing)) return;
    try {
      await this.reloadTopology();
    } catch { /* the next read tries again; what is shown stays */ }
  }

  /** The cells and the deleted cells, read again together: a cell deleted as lost appears in the second at once. */
  private async reloadTopology() {
    const topology = await fetchTopology();
    this.cells = topology.cells;
    this.retired = topology.retiredCells ?? [];
  }

  // ── moving users out ──

  private runningRebalance(cell: CellStatus): CellRebalance | undefined {
    return this.rebalances.find(rebalance => rebalance.from === cell.id && rebalance.state === 'running');
  }

  /** Why users cannot be moved out of the cell now; empty when they can. */
  private rebalanceBlock(cell: CellStatus): string {
    if (cell.state === 'draining') return 'This cell is being drained, which moves all its users.';
    if (this.runningRebalance(cell)) return 'Users are already being moved out of this cell.';
    if (cell.users === 0) return 'The cell holds no users.';
    return '';
  }

  private openRebalance(cell: CellStatus) {
    this.rebalanceFrom = cell;
    this.rebalanceCount = '';
    this.rebalanceTarget = '';
    this.rebalanceError = '';
    this.rebalanceSubmitted = false;
    this.isRebalancing = false;
  }

  private closeRebalance() {
    this.rebalanceFrom = null;
  }

  private async submitRebalance(event: Event) {
    event.preventDefault();
    const from = this.rebalanceFrom;
    if (!from || this.isRebalancing) return;
    this.rebalanceSubmitted = true;
    if (rebalanceCountError(this.rebalanceCount, from.users, from.usersMore)) return;
    this.isRebalancing = true;
    this.rebalanceError = '';
    try {
      await startCellRebalance({ from: from.id, to: this.rebalanceTarget || undefined, count: Number(this.rebalanceCount.trim()) });
      this.rebalanceFrom = null;
      this.rebalances = await fetchCellRebalances();
    } catch (error) {
      this.rebalanceError = rebalanceRefusalText((error as ApiError).details) ?? (error instanceof Error ? error.message : 'Failed to start moving the users');
    } finally {
      this.isRebalancing = false;
    }
  }

  private async handleStopRebalance(rebalance: CellRebalance) {
    this.actionError = '';
    try {
      await stopCellRebalance(rebalance.id);
    } catch (error) {
      this.actionError = rebalanceRefusalText((error as ApiError).details) ?? (error instanceof Error ? error.message : 'Failed to stop');
    }
    try {
      this.rebalances = await fetchCellRebalances();
    } catch { /* the progress is read again by the next poll */ }
  }

  // ── routing ──

  private get openCell(): CellStatus | null {
    return this.route.id ? this.cells.find(cell => cell.id === this.route.id) ?? null : null;
  }

  /** The region an `edit=sites.<region>` editor is about. */
  private get sitesRegion(): Region | null {
    const id = this.route.edit?.startsWith('sites.') ? this.route.edit.slice('sites.'.length) : null;
    return id ? this.regions.find(region => region.id === id) ?? null : null;
  }

  private get editorMode(): 'view' | 'edit' | 'create' | 'region' | 'sites' {
    if (this.route.create) return 'create';
    if (this.route.edit === 'region') return 'region';
    if (this.sitesRegion) return 'sites';
    return this.editGroup && this.openCell ? 'edit' : 'view';
  }

  private get editGroup(): CellGroup | null {
    return this.route.edit === 'placement' || this.route.edit === 'addresses' || this.route.edit === 'keys' ? this.route.edit : null;
  }

  private openView(cell: CellStatus) {
    dispatchRecordRoute(this, { id: cell.id, edit: null, create: false });
  }

  private closePanel() {
    const key = this.route.id;
    dispatchRecordRoute(this, { id: null, edit: null, create: false, layout: null });
    if (key) void this.updateComplete.then(() => this.table?.focusRow(key));
  }

  private get draftSnapshot(): string {
    return JSON.stringify([
      this.draftId, this.draftRegionId, this.draftState, this.draftWeight, this.draftInternalUrl, this.draftServiceUrl, this.draftMtlsUrl,
      this.draftCertificates, this.draftPublicKeys, this.draftPartitionId, [...this.draftSites].sort(),
    ]);
  }

  /** Closing an editor with unsaved changes asks first; the draft is dropped only on a yes. */
  private async cancelEditor() {
    if (this.draftSnapshot !== this.draftBaseline && !await confirmDiscardDraft()) return;
    dispatchRecordRoute(this, { edit: null, create: false });
  }

  // ── draft ──

  private resetDraft() {
    const cell = this.editorMode === 'edit' ? this.openCell : null;
    const region = this.sitesRegion;
    this.draftId = '';
    this.draftRegionId = cell?.regionId ?? this.regions[0]?.id ?? '';
    // A new cell takes no users until it is opened: it is registered before anything is checked against it.
    this.draftState = cell?.state ?? 'closed';
    this.draftWeight = String(cell?.weight ?? 100);
    this.draftInternalUrl = cell?.internalUrl ?? '';
    this.draftServiceUrl = cell?.serviceUrl ?? '';
    this.draftMtlsUrl = cell?.mtlsUrl ?? '';
    this.draftCertificates = (cell?.trustedCertificates ?? []).join('\n');
    this.draftPublicKeys = publicKeysText(cell?.publicKeys ?? []);
    this.draftPartitionId = this.partitions[0]?.id ?? '';
    this.draftSites = region ? this.edges.filter(edge => edge.regionId === region.id).map(edge => edge.id) : [];
    this.formError = '';
    this.submitted = false;
    this.isSaving = false;
    this.draftBaseline = this.draftSnapshot;
  }

  private get idError(): string {
    const id = this.draftId.trim();
    if (!id) return this.submitted ? 'An ID is required.' : '';
    if (!validId(id)) return ID_RULE;
    if (this.editorMode === 'create' && this.cells.some(cell => cell.id === id)) return 'A cell with this ID already exists.';
    if (this.editorMode === 'region' && this.regions.some(region => region.id === id)) return 'A region with this ID already exists.';
    return '';
  }

  private get weightError(): string {
    return /^\d+$/.test(this.draftWeight.trim()) ? '' : 'A whole number, 0 or more.';
  }

  private get internalUrlError(): string {
    if (!this.draftInternalUrl.trim()) return this.submitted ? 'An address is required.' : '';
    return addressError(this.draftInternalUrl.trim(), false);
  }

  private get serviceUrlError(): string {
    if (!this.draftServiceUrl.trim()) return this.submitted ? 'An address is required.' : '';
    return addressError(this.draftServiceUrl.trim(), false);
  }

  private get mtlsUrlError(): string {
    return this.draftMtlsUrl.trim() ? addressError(this.draftMtlsUrl.trim(), true) : '';
  }

  private get certificatesError(): string {
    const text = this.draftCertificates.trim();
    if (!text) return '';
    const certificates = certificatesOf(text);
    if (certificates.length === 0 || text.replace(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g, '').trim()) {
      return 'PEM certificates only: each from -----BEGIN CERTIFICATE----- to -----END CERTIFICATE-----.';
    }
    return new Set(certificates).size === certificates.length ? '' : 'The same certificate is pasted twice.';
  }

  /** Empty until submitted (a new cell has none yet), then the first thing wrong with the pasted keys. */
  private get publicKeysError(): string {
    if (!this.draftPublicKeys.trim() && !this.submitted) return '';
    return parsePublicKeys(this.draftPublicKeys).error;
  }

  private async handleSubmit(event: Event) {
    event.preventDefault();
    if (this.isSaving) return;
    this.submitted = true;
    this.actionError = '';
    const mode = this.editorMode;
    if (mode === 'region') return this.saveRegion();
    if (mode === 'sites') return this.saveSites();

    const group = this.editGroup;
    const existing = this.openCell;
    const placement = mode === 'create' || group === 'placement';
    const addresses = mode === 'create' || group === 'addresses';
    const keys = mode === 'create' || group === 'keys';
    if (mode === 'create' && !this.draftRegionId) {
      this.formError = 'Choose a region.';
      return;
    }
    if (mode === 'create' && (this.idError || !this.draftId.trim())) return;
    if (placement && this.weightError) return;
    if (keys && parsePublicKeys(this.draftPublicKeys).error) return;
    if (addresses && (this.internalUrlError || !this.draftInternalUrl.trim() || this.serviceUrlError || !this.draftServiceUrl.trim() || this.mtlsUrlError || this.certificatesError)) return;

    const next: Cell = {
      id: mode === 'create' ? this.draftId.trim() : existing!.id,
      regionId: mode === 'create' ? this.draftRegionId : existing!.regionId,
      state: placement ? this.draftState : existing!.state,
      weight: placement ? Number(this.draftWeight.trim()) : existing!.weight,
      internalUrl: addresses ? this.draftInternalUrl.trim() : existing!.internalUrl,
      serviceUrl: addresses ? this.draftServiceUrl.trim() : existing!.serviceUrl,
      mtlsUrl: addresses ? this.draftMtlsUrl.trim() || null : existing!.mtlsUrl ?? null,
      trustedCertificates: addresses ? certificatesOf(this.draftCertificates) : existing!.trustedCertificates,
      publicKeys: keys ? parsePublicKeys(this.draftPublicKeys).keys! : existing!.publicKeys,
    };

    if (mode !== 'create' && placement && existing && !(await this.confirmPlacement(existing, next))) return;

    this.isSaving = true;
    this.formError = '';
    try {
      if (mode === 'create') {
        await createCell(next);
        this.cells = [...this.cells, { ...next, users: 0, usersMore: false, moving: 0 }].sort((a, b) => a.id.localeCompare(b.id));
        dispatchRecordRoute(this, { id: next.id, edit: null, create: false });
      } else {
        await updateCell(next);
        this.cells = this.cells.map(cell => cell.id === next.id ? { ...cell, ...next } : cell);
        dispatchRecordRoute(this, { edit: null, create: false });
      }
    } catch (error) {
      // The cell is put into the open state and does not agree with the others of its partition, or did not answer: central names the settings.
      this.formError = rebalanceRefusalText((error as ApiError).details) ?? (error instanceof Error ? error.message : 'Failed to save the cell');
    } finally {
      this.isSaving = false;
    }
  }

  /** The two placements that cannot be taken back are confirmed: draining moves every user out, and the last open cell with a weight takes the sign-ins. */
  private async confirmPlacement(existing: Cell, next: Cell): Promise<boolean> {
    const risks = placementRisks(existing, next, this.cells, this.regions);
    if (risks.drains) {
      const held = this.cells.find(cell => cell.id === existing.id);
      const users = held?.usersMore ? 'more than 10,000' : String(held?.users ?? 0);
      const confirmed = await confirmDestructiveAction({
        title: 'Drain the cell?',
        messagePrefix: 'Set cell ',
        messageSubject: existing.id,
        messageSuffix: ` to Draining? Every user of this cell (${users}) will be moved to the other cells of its partition; this cannot be rolled back.`,
        confirmLabel: 'Drain the cell',
      });
      if (!confirmed) return false;
    }
    if (risks.closesSignIn) {
      const confirmed = await confirmDestructiveAction({
        title: 'No cell would take sign-ins',
        messagePrefix: 'Cell ',
        messageSubject: existing.id,
        messageSuffix: ' is the last open cell with a weight above 0 in its partition. No new sign-in can start after this, until a cell is open with a weight above 0 again.',
        confirmLabel: 'Save anyway',
      });
      if (!confirmed) return false;
    }
    return true;
  }

  private async saveRegion() {
    if (this.idError || !this.draftId.trim()) return;
    // central writes its one partition at its first start, so there is always one to put the region in
    const partitionId = this.draftPartitionId || this.partitions[0]?.id;
    if (!partitionId) {
      this.formError = 'central reports no partition. Reload the page; it writes one when it starts.';
      return;
    }
    const id = this.draftId.trim();
    this.isSaving = true;
    this.formError = '';
    try {
      await createRegion(id, partitionId);
      this.regions = [...this.regions, { id, partitionId }].sort((a, b) => a.id.localeCompare(b.id));
      dispatchRecordRoute(this, { edit: null, create: false });
    } catch (error) {
      this.formError = error instanceof Error ? error.message : 'Failed to save the region';
    } finally {
      this.isSaving = false;
    }
  }

  /** One request per edge whose region changes: put in this region, or taken out of it. */
  private async saveSites() {
    const region = this.sitesRegion!;
    const wanted = new Set(this.draftSites);
    const changes = this.ownEdges
      .map(edge => ({ edge, regionId: wanted.has(edge.id) ? region.id : edge.regionId === region.id ? null : edge.regionId ?? null }))
      .filter(change => (change.edge.regionId ?? null) !== change.regionId);
    this.isSaving = true;
    this.formError = '';
    let failing = '';
    try {
      for (const change of changes) {
        failing = change.edge.id;
        await setEdgeRegion(change.edge.id, change.regionId);
        this.edges = this.edges.map(edge => edge.id === change.edge.id ? { ...edge, regionId: change.regionId } : edge);
      }
      dispatchRecordRoute(this, { edit: null, create: false });
    } catch (error) {
      const reason = error instanceof Error ? error.message : 'Failed to save the edges of the region';
      // The edges before the failing one are already moved; saying which is the one that was not tells the operator what to retry.
      this.formError = failing ? `Edge ${failing} was not changed: ${reason}` : reason;
    } finally {
      this.isSaving = false;
    }
  }

  private async handleDeleteCell(cell: CellStatus) {
    // With another cell of the partition its answers go there first; alone in its partition there is nobody to hand them to.
    if (heirCandidates(cell, this.cells, this.regions).length > 0) {
      this.deleteFor = cell;
      this.deleteHeir = '';
      this.deleteForce = false;
      this.deleteAudit = false;
      this.deleteError = '';
      this.isDeleting = false;
      return;
    }
    const audit = this.auditWarning(cell);
    const confirmed = await confirmDestructiveAction({
      title: 'Delete cell',
      messagePrefix: 'Delete cell ',
      messageSubject: cell.id,
      messageSuffix: `? Its ID is in every value it issued, so it should never be registered again for another cell.${audit ? ` ${audit.text}` : ''}`,
      confirmLabel: 'Delete',
      acknowledgement: audit?.acknowledgement,
    });
    if (!confirmed) return;
    await this.deleteWith(cell, audit ? { discardAudit: true } : {});
  }

  /** What deleting the cell destroys of the audit history of users that moved out of it, when it holds some. */
  private auditWarning(cell: CellStatus) {
    return cell.auditHistory && holdsAuditHistory(cell) ? auditHistoryWarning(cell.auditHistory, at => formatDateTime(at, localZone())) : null;
  }

  private closeDelete() {
    this.deleteFor = null;
  }

  private async submitDelete(event: Event) {
    event.preventDefault();
    const cell = this.deleteFor;
    if (!cell || this.isDeleting) return;
    this.isDeleting = true;
    this.deleteError = '';
    try {
      const confirmedAudit = this.deleteAudit && holdsAuditHistory(cell);
      const retirement = await deleteCell(cell.id, { ...(this.deleteForce ? { force: true } : { heir: this.deleteHeir || undefined }), ...(confirmedAudit ? { discardAudit: true } : {}) });
      this.deleteFor = null;
      if (retirement === null) {
        this.cells = this.cells.filter(candidate => candidate.id !== cell.id);
        if (this.route.id === cell.id) dispatchRecordRoute(this, { id: null, edit: null, create: false, layout: null });
      } else {
        // The cell stays, closed, with its retirement: read it back, and the poll follows it to the end.
        await this.reloadTopology();
      }
    } catch (error) {
      const details = (error as ApiError).details;
      this.deleteError = rebalanceRefusalText(details) ?? retirementRefusalText(details) ?? auditRefusalText(details, at => formatDateTime(at, localZone())) ?? deleteRefusal(error).message;
    } finally {
      this.isDeleting = false;
    }
  }

  private async handleCancelRetirement(cell: CellStatus) {
    const retirement = cell.retirement;
    if (!retirement) return;
    this.actionError = '';
    try {
      await cancelCellRetirement(retirement.id);
    } catch (error) {
      this.actionError = error instanceof Error ? error.message : 'Failed to cancel the retirement';
    }
    try {
      await this.reloadTopology();
    } catch { /* the next poll reads it again */ }
  }

  /** Replaces the handoff key of the cell, after a confirmation that says what it costs and how long it takes to reach every cell. */
  private async handleReplaceKey(cell: CellStatus) {
    if (this.replacingKeyOf) return;
    const dialog = replaceKeyDialog();
    const confirmed = await confirmDestructiveAction({
      title: dialog.title,
      messagePrefix: dialog.messagePrefix,
      messageSubject: cell.id,
      messageSuffix: dialog.messageSuffix,
      confirmLabel: dialog.confirmLabel,
    });
    if (!confirmed || this.replacingKeyOf) return;
    this.replacingKeyOf = cell.id;
    this.keyFeedback = null;
    try {
      const keyId = await rotateCellHandoffKey(cell.id);
      // The answer carries the id only: the time the key began to sign is central's, read back below, never this computer's clock.
      this.cells = this.cells.map(candidate => candidate.id === cell.id ? { ...candidate, handoffKey: { keyId } } : candidate);
      this.keyFeedback = { cellId: cell.id, kind: 'ok', text: keyReplacedText(cell.id) };
      try {
        await this.reloadTopology();
      } catch { /* the poll or the next read shows it */ }
    } catch (error) {
      this.keyFeedback = { cellId: cell.id, kind: 'error', text: error instanceof Error ? error.message : 'Failed to replace the handoff key' };
    } finally {
      this.replacingKeyOf = null;
      // The button was disabled while the request ran, which dropped the focus: it returns to the button.
      await this.updateComplete;
      // The button is drawn by the card, which updates after this screen does.
      await Promise.all(Array.from(this.renderRoot.querySelectorAll<VersolaRecordCard>('versola-record-card'), card => card.updateComplete));
      if (this.route.id === cell.id) this.renderRoot.querySelector<HTMLButtonElement>('button[data-replace-key]')?.focus();
    }
  }

  /** The cell is gone for good with its users: central deletes it although the directory still places users in it. */
  private async handleDeleteLostCell(cell: CellStatus) {
    // the audit history of the users that moved out of it is in its database, which is gone: the dialog says how much of it is lost
    const audit = this.auditWarning(cell);
    const confirmed = await confirmDestructiveAction({
      title: 'Delete a lost cell',
      messagePrefix: 'Delete cell ',
      messageSubject: cell.id,
      messageSuffix: ` as lost? Use this only when the cell is gone for good, with its database. ${cell.usersMore ? `${heldUsersSentence(cell).replace(/^./, first => first.toUpperCase())}` : `The ${cell.users} user(s)`} the directory still places in it stay in the directory and cannot sign in, and their emails, phones and logins stay taken until they are released under Deleted cells. A working cell is retired by moving its users out instead.${audit ? ` ${audit.text}` : ''}`,
      confirmLabel: 'Delete as lost',
      acknowledgement: audit?.acknowledgement,
    });
    if (!confirmed) return;
    // `lost` needs no `discardAudit`: the acknowledgement above is what confirms the history goes with it
    await this.deleteWith(cell, { lost: true });
  }

  private async deleteWith(cell: CellStatus, options: { lost?: boolean; force?: boolean; discardAudit?: boolean }) {
    this.actionError = '';
    try {
      await deleteCell(cell.id, options);
      this.cells = this.cells.filter(candidate => candidate.id !== cell.id);
      if (this.route.id === cell.id) dispatchRecordRoute(this, { id: null, edit: null, create: false, layout: null });
      // The users it held are still in the directory: the deleted cell is listed at once, with them.
      try { await this.reloadTopology(); } catch { /* the next read shows it */ }
    } catch (error) {
      const refusal = deleteRefusal(error);
      if (refusal.kind === 'tokens' && !options.force) {
        // The only refusal `force` lifts, so it is offered here and nowhere else, with what it costs.
        const forced = await confirmDestructiveAction({
          title: 'Delete the cell and invalidate refresh tokens?',
          messagePrefix: 'Cell ',
          messageSubject: cell.id,
          messageSuffix: ` ${refusal.tokens === null ? 'did not say whether it still answers for refresh tokens of users moved out of it' : `still answers for ${refusal.tokens} refresh token(s) of users moved out of it`}. `
            + 'The edge does not know a deleted cell, so deleting it now makes those refresh tokens invalid: the apps that hold them have to sign in again.',
          confirmLabel: 'Delete and invalidate',
        });
        if (forced) await this.deleteWith(cell, { ...options, force: true });
        return;
      }
      this.actionError = auditRefusalText((error as ApiError).details, at => formatDateTime(at, localZone())) ?? refusal.message;
    }
  }

  /** Releases the addresses of the users a deleted cell still holds, after a confirmation that says what is removed and that nothing comes back. */
  private async handleReleaseAddresses(retired: RetiredCell) {
    if (this.releasingCell || releasing(retired)) return;
    const confirmed = await confirmDestructiveAction({
      title: 'Release addresses',
      messagePrefix: 'Release the addresses of the users of deleted cell ',
      messageSubject: retired.cellId,
      messageSuffix: `? ${releaseDialogText(retired)}`,
      confirmLabel: 'Release addresses',
    });
    if (!confirmed || this.releasingCell) return;
    this.releasingCell = retired.cellId;
    this.releaseFeedback = null;
    try {
      await releaseRetiredCell(retired.cellId);
      this.releaseFeedback = { kind: 'ok', text: `The release of the addresses of deleted cell ${retired.cellId} is ordered. It runs in the background: the users still held go down as they are removed.` };
    } catch (error) {
      this.releaseFeedback = { kind: 'error', text: releaseFailureText(error) };
    } finally {
      this.releasingCell = null;
    }
    // Read again either way: what was ordered shows as Releasing, and a cell that is not a deleted cell any more is gone from the list.
    try { await this.reloadTopology(); } catch { /* the next poll reads it again */ }
  }

  private async handleDeleteRegion(region: Region) {
    const confirmed = await confirmDestructiveAction({
      title: 'Delete region',
      messagePrefix: 'Delete region ',
      messageSubject: region.id,
      messageSuffix: '?',
      confirmLabel: 'Delete',
    });
    if (!confirmed) return;
    this.actionError = '';
    try {
      await deleteRegion(region.id);
      this.regions = this.regions.filter(candidate => candidate.id !== region.id);
    } catch (error) {
      this.actionError = error instanceof Error ? error.message : 'Failed to delete the region';
    }
  }

  // ── list ──

  /** The operator's own edges: a partner's edge is in no region. */
  private get ownEdges(): Edge[] {
    return this.edges.filter(edge => edge.groupKind !== 'partner');
  }

  private get filteredCells(): CellStatus[] {
    const query = this.searchQuery.trim().toLowerCase();
    return this.cells.filter(cell => (this.filter === 'all' || cell.state === this.filter)
      && (!query || cell.id.toLowerCase().includes(query) || cell.regionId.toLowerCase().includes(query)));
  }

  private stateChip(cell: CellStatus) {
    const differs = cell.settingsDiffer?.length ? html`<span class="chip warn">${statusIcon('alert', 'icon', 14)}Settings differ</span>` : '';
    if (cell.retirement) {
      const failed = cell.retirement.state === 'failed';
      return html`<span class="chip">Closed</span><span class="chip ${failed ? 'danger' : 'warn'}">${failed ? 'Retirement failed' : 'Retiring'}</span>${differs}`;
    }
    switch (cell.state) {
      case 'open': return html`<span class="chip ok">${statusIcon('check', 'icon', 14)}Open</span>${differs}`;
      case 'draining': return html`<span class="chip warn">Draining</span>${cell.drainBlocked ? html`<span class="chip warn">Blocked</span>` : ''}${differs}`;
      default: return html`<span class="chip">Closed</span>${differs}`;
    }
  }

  private partitionOf(regionId: string): string {
    return this.regions.find(region => region.id === regionId)?.partitionId ?? '';
  }

  private renderToolbar() {
    const options: Array<{ id: CellFilter; label: string }> = [{ id: 'all', label: 'All' }, ...STATES.map(option => ({ id: option.id, label: option.label }))];
    return html`
      <div class="list-toolbar">
        <input class="search-input" type="search" aria-label="Search cells" placeholder="Cell ID or region"
          .value=${this.searchQuery} @input=${(e: Event) => this.searchQuery = (e.target as HTMLInputElement).value} />
        <versola-filter-bar label="Filter cells"
          .options=${options}
          .value=${this.filter}
          @change=${(e: CustomEvent<{ id: string }>) => this.filter = e.detail.id as CellFilter}></versola-filter-bar>
      </div>
    `;
  }

  private renderTable() {
    const columns: DataTableColumn<CellStatus>[] = [
      { id: 'cell', label: 'Cell', cell: cell => html`
        <button type="button" class="row-link" aria-label=${`Open cell ${cell.id}`}>
          <span class="row-title">${cell.id}</span>
        </button>` },
      { id: 'region', label: 'Region', cell: cell => html`<div class="chips"><span class="chip">${cell.regionId}</span></div>` },
      { id: 'state', label: 'State', cell: cell => html`<div class="chips">${this.stateChip(cell)}</div>${cell.retirement ? html`<div class="hint">${this.retirementCell(cell.retirement)}</div>` : ''}` },
      { id: 'weight', label: 'Weight', class: 'muted', cell: cell => String(cell.weight) },
      { id: 'users', label: 'Users', class: 'muted', cell: cell => heldUsersText(cell) },
      { id: 'moving', label: 'Moving', class: 'muted', cell: cell => String(cell.moving) },
      { id: 'address', label: 'Address', cell: cell => html`<span class="mono">${cell.internalUrl}</span>` },
    ];
    const menuItems = (cell: CellStatus): RowMenuItem[] => [
      { label: 'Open', onSelect: () => this.openView(cell) },
      { label: 'Copy cell ID', onSelect: () => void copyToClipboard(cell.id) },
      ...(this.canManage && cell.state !== 'draining' ? [{
        label: 'Move users out…', ariaLabel: `Move users out of ${cell.id}`, disabledReason: this.rebalanceBlock(cell) || undefined, onSelect: () => this.openRebalance(cell),
      }] : []),
      ...(this.canManage && cell.retirement ? [{ label: 'Cancel retirement', ariaLabel: `Cancel the retirement of ${cell.id}`, onSelect: () => void this.handleCancelRetirement(cell) }] : []),
      ...(this.canManage && cell.state === 'closed' && !cell.retirement ? [{ label: 'Delete cell', danger: true, ariaLabel: `Delete cell ${cell.id}`, onSelect: () => void this.handleDeleteCell(cell) }] : []),
    ];
    return html`
      <versola-data-table selectable
        .columns=${columns}
        .rows=${this.filteredCells}
        .rowKey=${(cell: CellStatus) => cell.id}
        .selectedKey=${this.editorMode === 'view' ? this.route.id : null}
        .menuItems=${menuItems}
        .menuLabel=${(cell: CellStatus) => `Actions for ${cell.id}`}
        @row-select=${(e: CustomEvent<{ row: CellStatus }>) => this.openView(e.detail.row)}
      ></versola-data-table>
    `;
  }

  /** The deleted cells whose users the directory still places in them: their addresses stay taken until an operator releases them. */
  private renderRetired() {
    const held = heldRetiredCells(this.retired);
    if (held.length === 0) return nothing;
    const zone = localZone();
    const columns: DataTableColumn<RetiredCell>[] = [
      { id: 'cell', label: 'Cell', cell: retired => html`<span class="row-title">${retired.cellId}</span>` },
      { id: 'deleted', label: 'Deleted', class: 'muted', cell: retired => formatDateTime(retired.retiredAt, zone) },
      { id: 'users', label: 'Users still held', class: 'muted', cell: retired => heldUsersText(retired) },
      { id: 'state', label: 'State', cell: retired => releasing(retired)
        ? html`<div class="chips"><span class="chip warn">Releasing</span></div><div class="hint">Ordered ${formatDateTime(retired.releaseOrderedAt ?? '', zone)}</div>`
        : html`<div class="chips"><span class="chip">Addresses held</span></div>` },
    ];
    const menuItems = (retired: RetiredCell): RowMenuItem[] => [
      { label: 'Release addresses', danger: true, ariaLabel: `Release the addresses of deleted cell ${retired.cellId}`,
        disabledReason: releaseBlock(retired) || (this.releasingCell === retired.cellId ? 'The order is being sent.' : undefined), onSelect: () => void this.handleReleaseAddresses(retired) },
    ];
    return html`
      <section class="retired" aria-labelledby="retired-title">
        <h2 id="retired-title">Deleted cells</h2>
        <p class="sub">The users of these cells are still in the directory, so they cannot sign in and their emails, phones and logins stay taken. Release the addresses only when the data of the cell will not come back.</p>
        ${this.releaseFeedback ? html`<div class="banner ${this.releaseFeedback.kind === 'ok' ? 'ok' : 'warn'}" role=${this.releaseFeedback.kind === 'ok' ? 'status' : 'alert'}><div class="banner-text">${this.releaseFeedback.text}</div></div>` : nothing}
        <versola-data-table
          .columns=${columns}
          .rows=${held}
          .rowKey=${(retired: RetiredCell) => retired.cellId}
          .menuItems=${this.canManage ? menuItems : null}
          .menuLabel=${(retired: RetiredCell) => `Actions for deleted cell ${retired.cellId}`}
        ></versola-data-table>
      </section>
    `;
  }

  private renderRegions() {
    return html`
      <div class="regions">
        ${this.regions.length === 0 ? html`
          <versola-record-card heading="Regions" subheading="A region is one metro: a cell and an edge site are each in one. Add a region before the first cell." .body=${html`
            <versola-record-row .value=${this.canManage
              ? html`<button type="button" class="btn btn-secondary btn-sm" @click=${() => dispatchRecordRoute(this, { id: null, edit: 'region', create: false })}>Add region</button>`
              : html`<span class="muted">No regions yet.</span>`}></versola-record-row>
          `}></versola-record-card>
        ` : this.regions.map(region => {
          const cells = this.cells.filter(cell => cell.regionId === region.id);
          const sites = this.edges.filter(edge => edge.regionId === region.id);
          const empty = cells.length === 0 && sites.length === 0;
          return html`
            <versola-record-card heading=${`Region ${region.id}`} subheading=${`Partition ${region.partitionId}`} .body=${html`
              ${this.row('Cells', cells.length ? html`<div class="tag-list">${cells.map(cell => html`<span class="tag">${cell.id}</span>`)}</div>` : html`<span class="muted">None</span>`)}
              ${this.row('Edge sites', sites.length ? html`<div class="tag-list">${sites.map(edge => html`<span class="tag">${edge.id}</span>`)}</div>` : html`<span class="muted">None</span>`)}
              ${this.canManage ? html`<versola-record-row .value=${html`<div class="region-actions">
                <button type="button" class="btn btn-secondary btn-sm" aria-label=${`Edit edge sites of ${region.id}`}
                  @click=${() => dispatchRecordRoute(this, { id: null, edit: `sites.${region.id}`, create: false })}>Edit edge sites</button>
                ${empty ? html`<button type="button" class="btn btn-secondary btn-sm" aria-label=${`Delete region ${region.id}`}
                  @click=${() => this.handleDeleteRegion(region)}>Delete region</button>` : ''}
              </div>`}></versola-record-row>` : ''}
            `}></versola-record-card>`;
        })}
        ${this.regions.length > 0 && this.canManage ? html`
          <button type="button" class="btn btn-secondary" @click=${() => dispatchRecordRoute(this, { id: null, edit: 'region', create: false })}>Add region</button>` : ''}
      </div>
    `;
  }

  // ── record ──

  private row(label: string, value: unknown, fixed = '') {
    return html`<versola-record-row .label=${label} .fixed=${fixed} .value=${value}></versola-record-row>`;
  }

  private tokensText(cell: CellStatus) {
    // Absent is a cell that did not answer in time: not known, which is not the same as none.
    if (cell.tokens === undefined) return html`<span class="muted">Unknown: the cell did not answer</span>`;
    if (cell.tokens === 0) return html`0`;
    return html`${cell.tokens}${cell.tokensUntil ? html`<span class="muted"> · the last expires ${formatDateTime(cell.tokensUntil, localZone())}</span>` : ''}`;
  }

  private sessionsText(cell: CellStatus) {
    if (cell.sessions === undefined) return html`<span class="muted">Unknown: the cell did not answer</span>`;
    return html`${cell.sessions}`;
  }

  /** The list's cell of a retirement: to whom, how far, and why it stopped. */
  private retirementCell(retirement: CellRetirement) {
    return html`<span>To <span class="mono">${retirement.heir}</span> · ${retirementProgressText(retirement)}</span>${retirement.failure ? html`<div class="hint">${retirementFailureText(retirement.failure)}</div>` : ''}`;
  }

  private renderRetirementCard(cell: CellStatus) {
    const retirement = cell.retirement;
    if (!retirement) return '';
    const failed = retirement.state === 'failed';
    const percent = retirementPercent(retirement);
    return html`
      <versola-record-card heading="Retirement" subheading="The cell is closed. Its answers for moved-out users are being copied to its heir, and then it is deleted." .body=${html`
        ${failed && retirement.failure ? html`<div class="banner warn" role="status"><div class="banner-text"><div class="banner-title">${statusIcon('alert')}The retirement is waiting</div>
          <div>${retirementFailureText(retirement.failure)} It is tried again by itself; cancel it to keep the cell.</div></div></div>` : ''}
        ${this.row('State', html`<div class="chips"><span class="chip ${failed ? 'danger' : 'warn'}">${failed ? 'Failed' : 'Running'}</span></div>`)}
        ${this.row('Heir', html`<span class="mono">${retirement.heir}</span><div class="hint">The cell that answers for the refresh tokens and browser sessions of users moved out of this cell, once it is deleted.</div>`)}
        ${this.row('Progress', html`${retirementProgressText(retirement)}${percent === null ? '' : html`<span class="muted"> · ${percent}%</span>`}`)}
        ${this.row('Started', html`${formatDateTime(retirement.startedAt, localZone())}`)}
        ${this.canManage ? html`<versola-record-row .value=${html`<div class="progress-actions">
          <button type="button" class="btn btn-secondary btn-sm" aria-label=${`Cancel the retirement of ${cell.id}`} @click=${() => this.handleCancelRetirement(cell)}>Cancel retirement</button></div>
          <div class="hint">The heir keeps what was copied; it expires by itself.</div>`}></versola-record-row>` : ''}
      `}></versola-record-card>`;
  }

  /** The users a drain or a rebalance cannot get past: how many, why (the reasons of the first ones), and the link to their moves. */
  private moveBlockers(cell: CellStatus) {
    const text = moveBlockersText(cell.moveBlockers);
    if (!text) return '';
    return html`<div class="banner warn move-blockers" role="status" data-testid="move-blockers"><div class="banner-text"><div class="banner-title">${statusIcon('alert')}${text}</div>
      <div>A drain or a rebalance leaves them where they are, and repeating the move does not help. <a href="#user-moves" @click=${(e: Event) => this.showFailedMoves(e, cell)}>Show the failed moves out of ${cell.id}</a></div></div></div>`;
  }

  private showFailedMoves(event: Event, cell: CellStatus) {
    event.preventDefault();
    this.movesFocus = { cell: cell.id, phase: 'failed' };
    void this.updateComplete.then(() => this.renderRoot.querySelector('versola-user-moves')?.scrollIntoView({ block: 'start' }));
  }

  /** A draining cell that still has users, none of them on the way out, and unfinished moves into it: those users are taken by no other
   *  move until theirs ends, so the drain waits for them, and a move that is stuck on its way in keeps it open. */
  private drainWaitingForArrivals(cell: CellStatus) {
    const arriving = cell.arriving ?? 0;
    if (cell.state !== 'draining' || arriving === 0 || cell.moving > 0 || cell.users === 0) return '';
    return html`<div class="banner warn drain-warning" role="status" data-testid="drain-arrivals"><div class="banner-text"><div class="banner-title">${statusIcon('alert')}The drain is waiting for ${arriving === 1 ? '1 move' : `${arriving} moves`} into this cell</div>
      <div>A user who is still being moved into ${cell.id} is not moved out until that move is finished. If it does not finish by itself, send it again or finish it by hand. <a href="#user-moves" @click=${(e: Event) => this.showMovesOf(e, cell)}>Show the moves of ${cell.id}</a></div></div></div>`;
  }

  private showMovesOf(event: Event, cell: CellStatus) {
    event.preventDefault();
    this.movesFocus = { cell: cell.id };
    void this.updateComplete.then(() => this.renderRoot.querySelector('versola-user-moves')?.scrollIntoView({ block: 'start' }));
  }

  /** Why a draining cell is waiting, by the closed code central gives. */
  private drainWaiting(cell: CellStatus) {
    const text = cell.drainBlocked === 'settings_differ'
      ? `The open cells of the partition are not configured as this cell is${cell.drainBlockedSettings?.length ? `: they differ in ${settingsText(cell.drainBlockedSettings)}` : ''}. Users are not moved to a cell that differs: make the settings agree, or open a cell that agrees.`
      : cell.drainBlocked === 'cell_unavailable'
        ? 'The open cells of the partition did not say what they are configured with, so no user is moved to them. Nothing is moved until one answers.'
        : 'No open cell of the partition with a weight above 0 can take these users. Nothing is moved until there is one: open a cell or give an open cell a weight.';
    return html`<div class="banner warn drain-warning" role="status"><div class="banner-text"><div class="banner-title">${statusIcon('alert')}The drain is waiting</div>
      <div>${text}</div></div></div>`;
  }

  private renderUsersCard(cell: CellStatus) {
    const draining = cell.state === 'draining';
    const block = this.rebalanceBlock(cell);
    return html`
      <versola-record-card heading=${draining ? 'Drain progress' : 'Users and moves'}
        subheading=${draining ? 'The users of this cell are being moved to the other cells of its partition.' : 'The users the directory places in this cell, and the moves that leave it.'} .body=${html`
        ${draining && cell.drainBlocked ? this.drainWaiting(cell) : ''}
        ${this.drainWaitingForArrivals(cell)}
        ${this.moveBlockers(cell)}
        ${this.row(draining ? 'Users left' : 'Users', html`${heldUsersText(cell)}${usersEstimated(cell) ? html`<div class="hint">An estimate from the statistics of the directory's database: it can lag behind after many users moved. The count is exact once 10,000 or fewer are left.</div>` : ''}`)}
        ${this.row('Moves in progress', html`${cell.moving}`)}
        ${(cell.arriving ?? 0) > 0 ? this.row('Moves into this cell', html`${cell.arriving}<div class="hint">Moves that bring a user into this cell and are not finished yet.</div>`) : ''}
        ${draining ? this.timeLeftRows(usersLeft(cell) ?? cell.users, cell, usersLeft(cell) === undefined) : ''}
        ${this.row('Carried refresh tokens', html`${this.tokensText(cell)}<div class="hint">Refresh tokens of users moved out of this cell that it still answers for, so the app is sent on to the new cell. Deleting the cell hands these answers to an heir cell of its partition first.</div>`)}
        ${this.row('Carried browser sessions', html`${this.sessionsText(cell)}<div class="hint">Browser sessions of users moved out of this cell that it still answers for, handed over in the same way.</div>`)}
        ${cell.auditHistory && holdsAuditHistory(cell)
          ? this.row('Audit history of moved-out users', html`${auditUsersText(cell.auditHistory.users, cell.auditHistory.more)}<span class="muted"> · kept until ${formatDateTime(cell.auditHistory.keptUntil, localZone())}</span>
            <div class="hint">What happened to these users in this cell before they moved out stays in its database, and their Activity tab reads it from here. Deleting the cell deletes it.</div>`)
          : ''}
        ${this.canManage && !draining ? html`<versola-record-row .value=${html`<div class="progress-actions">
          <button type="button" class="btn btn-secondary btn-sm" aria-label=${`Move users out of ${cell.id}`} ?disabled=${block !== ''} title=${block}
            @click=${() => this.openRebalance(cell)}>Move users out…</button></div>
          <div class="hint">Moves some of this cell's users to other cells of its partition. The cell keeps its state and keeps serving the rest.</div>`}></versola-record-row>` : ''}
      `}></versola-record-card>
      ${this.renderRebalanceCard(cell)}`;
  }

  /** The rate users leave the cell at, and the time the `remaining` users take at it: central's observed rate of the last minutes, so nothing is shown
   *  while it is unknown (nobody left lately). */
  private timeLeftRows(remaining: number, cell: CellStatus, remainingCapped = false) {
    const rate = moveRateText(cell.movedPerMinute);
    // more users than were counted, and no estimate of them: how many are left is not known, so no time is promised from the rate
    const left = remainingCapped ? (rate ? timeLeftCappedText(remaining) : '') : timeLeftText(remaining, cell.movedPerMinute);
    if (!left) return '';
    return html`${this.row('Rate', html`${rate}<div class="hint">Over the last few minutes; the same on every instance of central.</div>`)}
      ${this.row('Time left', remainingCapped ? html`Not known yet<div class="hint">${left}</div>` : html`${left}`)}`;
  }

  /** The latest rebalance of the cell: how far it has got, and a way to stop it while it runs. */
  private renderRebalanceCard(cell: CellStatus) {
    const rebalance = this.rebalances.find(candidate => candidate.from === cell.id);
    if (!rebalance) return '';
    const running = rebalance.state === 'running';
    const stateChip = running ? html`<span class="chip warn">Running</span>` : rebalance.state === 'done' ? html`<span class="chip ok">${statusIcon('check', 'icon', 14)}Done</span>` : html`<span class="chip">Stopped</span>`;
    return html`
      <versola-record-card heading="Moving users out" subheading=${running ? 'Some of this cell\'s users are being moved to other cells.' : 'The latest time some of this cell\'s users were moved to other cells.'} .body=${html`
        ${this.row('State', html`<div class="chips">${stateChip}</div>`)}
        ${this.row('Target', rebalance.to ? html`<span class="mono">${rebalance.to}</span>` : html`<span class="muted">The open cells of the partition, by weight</span>`)}
        ${this.row('Asked for', html`${rebalance.count}`)}
        ${this.row('Moved', html`${rebalance.moved}`)}
        ${this.row('Failed', html`${rebalance.failed}${rebalance.failed > 0 ? html`<div class="hint">A user whose move failed is not tried again by this rebalance. See User moves below.</div>` : ''}`)}
        ${this.row('Remaining', html`${rebalance.remaining}`)}
        ${running ? this.timeLeftRows(rebalance.remaining, cell) : ''}
        ${this.row('Started', html`${formatDateTime(rebalance.startedAt, localZone())}`)}
        ${running && this.canManage ? html`<versola-record-row .value=${html`<div class="progress-actions">
          <button type="button" class="btn btn-secondary btn-sm" aria-label=${`Stop moving users out of ${cell.id}`} @click=${() => this.handleStopRebalance(rebalance)}>Stop</button></div>
          <div class="hint">The moves that have started finish; no more are started.</div>`}></versola-record-row>` : ''}
      `}></versola-record-card>`;
  }

  /** What central says of the cell's settings: the names it differs in from the others of its partition. */
  private renderSettingsBanner(cell: CellStatus) {
    if (!cell.settingsDiffer?.length) return '';
    return html`<div class="banner warn drain-warning" role="status"><div class="banner-text"><div class="banner-title">${statusIcon('alert')}Settings differ from the other cells</div>
      <div>This cell is configured differently from another cell of its partition in ${settingsText(cell.settingsDiffer)}. No user is moved to or from it, and it is not opened, until they agree. The values are never shown: compare the configuration of the cells.</div></div></div>`;
  }

  private renderDeleteDialog() {
    const cell = this.deleteFor;
    if (!cell) return '';
    const heirs = heirCandidates(cell, this.cells, this.regions);
    const audit = this.auditWarning(cell);
    return html`
      <dialog class="modal" aria-labelledby="delete-title" @close=${() => this.closeDelete()}>
        <form @submit=${this.submitDelete} novalidate>
          <h2 id="delete-title">Delete cell ${cell.id}</h2>
          <p class="lead">The cell keeps answering for the refresh tokens and browser sessions of users moved out of it. Before it is deleted these answers go to an heir, another cell of its partition, so the apps and browsers that hold them keep working. The cell stays closed while they are copied, and its ID is never registered again.</p>
          <div class="form-group">
            <label for="delete-heir">Heir (Optional)</label>
            <select id="delete-heir" class="compact-input" .value=${this.deleteHeir} ?disabled=${this.deleteForce} aria-describedby="delete-heir-hint"
              @change=${(e: Event) => { this.deleteHeir = (e.target as HTMLSelectElement).value; }}>
              <option value="" ?selected=${this.deleteHeir === ''}>Chosen automatically</option>
              ${heirs.map(heir => html`<option value=${heir.id} ?selected=${heir.id === this.deleteHeir}>${heir.id} (${heir.regionId})</option>`)}
            </select>
            <div class="hint" id="delete-heir-hint">A cell that is not configured as ${cell.id} is, or does not answer, is refused.</div>
          </div>
          <div class="form-group">
            <label class="check-row" for="delete-force">
              <input id="delete-force" type="checkbox" .checked=${this.deleteForce} aria-describedby="delete-force-hint"
                @change=${(e: Event) => { this.deleteForce = (e.target as HTMLInputElement).checked; }} />
              Delete without handing over</label>
            <div class="hint" id="delete-force-hint">The cell is deleted now and nothing is handed to an heir: the refresh tokens and browser sessions of moved-out users become invalid, and the apps and browsers that hold them have to sign in again.</div>
          </div>
          ${audit ? html`
            <div class="banner warn" role="note"><div class="banner-text"><div class="banner-title">${statusIcon('alert')}${audit.title}</div><div>${audit.text}</div></div></div>
            <div class="form-group">
              <label class="check-row" for="delete-audit">
                <input id="delete-audit" type="checkbox" .checked=${this.deleteAudit}
                  @change=${(e: Event) => { this.deleteAudit = (e.target as HTMLInputElement).checked; }} />
                ${audit.acknowledgement}</label>
            </div>` : ''}
          ${this.deleteError ? html`<div class="editor-error" role="alert">${this.deleteError}</div>` : ''}
          <div class="modal-actions">
            <button type="button" class="btn btn-secondary" @click=${() => this.closeDelete()}>Cancel</button>
            <button type="submit" class="btn ${this.deleteForce ? 'btn-danger' : 'btn-primary'}" ?disabled=${this.isDeleting || (Boolean(audit) && !this.deleteAudit)}>${this.isDeleting ? 'Deleting…' : this.deleteForce ? 'Delete without handing over' : 'Delete and hand over'}</button>
          </div>
        </form>
      </dialog>`;
  }

  private renderRebalanceDialog() {
    const from = this.rebalanceFrom;
    if (!from) return '';
    const targets = rebalanceTargets(from, this.cells, this.regions);
    const countError = this.rebalanceSubmitted ? rebalanceCountError(this.rebalanceCount, from.users, from.usersMore) : '';
    return html`
      <dialog class="modal" aria-labelledby="rebalance-title" @close=${() => this.closeRebalance()}>
        <form @submit=${this.submitRebalance} novalidate>
          <h2 id="rebalance-title">Move users out of ${from.id}</h2>
          <p class="lead">A part of the users of the cell is moved to other cells in the background; the cell keeps its state and serves the rest. The users are picked at random, not the oldest first. Their browser sessions and apps keep working; a sign-in in progress is started again.</p>
          <div class="form-group">
            <label for="rebalance-count">Number of users</label>
            <input id="rebalance-count" type="text" inputmode="numeric" autocomplete="off" class="compact-input ${countError ? 'input-error' : ''}" .value=${this.rebalanceCount}
              aria-invalid=${countError ? 'true' : nothing} aria-describedby=${countError ? 'rebalance-count-error' : 'rebalance-count-hint'}
              @input=${(e: Event) => { this.rebalanceCount = (e.target as HTMLInputElement).value; }} />
            ${countError ? html`<div class="error-message" id="rebalance-count-error" role="alert">${countError}</div>`
              : html`<div class="hint" id="rebalance-count-hint">The cell holds ${heldUsersSentence(from)}.${from.usersMore ? ' Central checks the number you enter against the users the cell holds.' : ''}</div>`}
          </div>
          <div class="form-group">
            <label for="rebalance-target">Target cell (Optional)</label>
            <select id="rebalance-target" class="compact-input" .value=${this.rebalanceTarget} aria-describedby="rebalance-target-hint"
              @change=${(e: Event) => { this.rebalanceTarget = (e.target as HTMLSelectElement).value; }}>
              <option value="" ?selected=${this.rebalanceTarget === ''}>The open cells of the partition, by weight</option>
              ${targets.map(target => html`<option value=${target.id} ?selected=${target.id === this.rebalanceTarget}>${target.id} (${target.regionId})</option>`)}
            </select>
            <div class="hint" id="rebalance-target-hint">Open cells of the same partition. A cell that is not configured as ${from.id} is, or does not answer, is not used.</div>
          </div>
          ${this.rebalanceError ? html`<div class="editor-error" role="alert">${this.rebalanceError}</div>` : ''}
          <div class="modal-actions">
            <button type="button" class="btn btn-secondary" @click=${() => this.closeRebalance()}>Cancel</button>
            <button type="submit" class="btn btn-primary" ?disabled=${this.isRebalancing}>${this.isRebalancing ? 'Starting…' : 'Move users'}</button>
          </div>
        </form>
      </dialog>`;
  }

  /** Which key the cell signs the sign-ins it hands to another cell with (facts only: the key is never shown) and the way to replace it at once. */
  private renderHandoffKeyCard(cell: CellStatus) {
    const text = handoffKeyText(cell.handoffKey, at => formatWithOffset(at, localZone()));
    const feedback = this.keyFeedback?.cellId === cell.id ? this.keyFeedback : null;
    const replacing = this.replacingKeyOf === cell.id;
    return html`
      <versola-record-card heading="Sign-in handoff" subheading="The key this cell signs a sign-in with when it hands the person to another cell. Central makes it and replaces it on a schedule." .body=${html`
        ${feedback?.kind === 'ok' ? html`<div class="banner ok" role="status"><div class="banner-text"><div class="banner-title">${statusIcon('check')}${feedback.text}</div></div></div>` : ''}
        ${feedback?.kind === 'error' ? html`<div class="banner warn" role="alert"><div class="banner-text"><div class="banner-title">${statusIcon('alert')}${feedback.text}</div></div></div>` : ''}
        ${this.row('Key', text && cell.handoffKey
          ? html`${text.since}${text.next ? html`<div class="hint">${text.next}</div>` : ''}<div class="hint">Key ID <span class="mono key-id">${cell.handoffKey.keyId}</span></div>`
          : html`<span class="muted">${NO_HANDOFF_KEY_TEXT}</span>`)}
        ${this.canManage ? html`<versola-record-row .value=${html`<div class="progress-actions">
          <button type="button" class="btn btn-secondary btn-sm" data-replace-key aria-label=${replacing ? nothing : `Replace key for cell ${cell.id}`} ?disabled=${replacing} aria-busy=${replacing ? 'true' : 'false'}
            @click=${() => this.handleReplaceKey(cell)}>${replacing ? 'Replacing…' : 'Replace key'}</button></div>
          <div class="hint">${cell.handoffKey ? REPLACE_KEY_HINT : MAKE_KEY_HINT}</div>`}></versola-record-row>` : ''}
      `}></versola-record-card>`;
  }

  private renderGroups(cell: CellStatus) {
    const state = STATES.find(option => option.id === cell.state)!;
    return html`
      ${this.renderSettingsBanner(cell)}
      <versola-record-card heading="Placement" subheading="Whether new users are placed in this cell, and its share of them." ?editable=${this.canManage} .body=${html`
        ${this.row('State', html`<div class="chips">${this.stateChip(cell)}</div><div class="hint">${state.text}</div>`)}
        ${this.row('Weight', html`${cell.weight}<div class="hint">Its share of new users among the open cells of the deployment.</div>`)}
      `} @edit=${() => dispatchRecordRoute(this, { edit: 'placement', create: false })}></versola-record-card>

      ${this.renderUsersCard(cell)}
      ${this.renderRetirementCard(cell)}

      <versola-cell-limits .cellId=${cell.id} .canRead=${this.canReadLimits} .canOperate=${this.canOperateLimits} ?compact=${this.route.layout !== 'page'}></versola-cell-limits>

      <versola-record-card heading="Addresses" subheading="Where an edge reaches this cell's auth, and the certificates it is pinned by." ?editable=${this.canManage} .body=${html`
        ${this.row('Internal URL', html`<span class="mono">${cell.internalUrl}</span>`)}
        ${this.row('Service URL', html`<span class="mono">${cell.serviceUrl}</span>`)}
        ${this.row('Mutual-TLS URL', cell.mtlsUrl ? html`<span class="mono">${cell.mtlsUrl}</span>` : html`<span class="muted">None</span>`)}
        ${this.row('Pinned certificates', cell.trustedCertificates.length
          ? html`<div class="tag-list">${cell.trustedCertificates.map((_, index) => html`<span class="tag">Certificate ${index + 1}</span>`)}</div>`
          : html`<span class="muted">None: the endpoints are not pinned</span>`)}
      `} @edit=${() => dispatchRecordRoute(this, { edit: 'addresses', create: false })}></versola-record-card>

      ${this.renderHandoffKeyCard(cell)}

      <versola-record-card heading="Public keys" subheading="The keys the cell's auth signs its calls to central with." ?editable=${this.canManage} .body=${html`
        ${cell.publicKeys.length ? cell.publicKeys.map((key, index) => this.row(index === 0 ? 'Key 1 (encrypted to)' : `Key ${index + 1}`,
          html`<span class="mono">${key.kid}</span><div class="hint">RSA</div>`)) : this.row('Keys', html`<span class="muted">None: this cell cannot call central</span>`)}
      `} @edit=${() => dispatchRecordRoute(this, { edit: 'keys', create: false })}></versola-record-card>

      <versola-record-card heading="Fixed" fixedLabel="Fixed" .body=${html`
        ${this.row('Cell ID', html`<span class="mono">${cell.id}</span>`, 'Written in front of every value the cell issues')}
        ${this.row('Region', html`<span class="mono">${cell.regionId}</span>`, 'A cell is where its database is')}
        ${this.row('Partition', html`<span class="mono">${this.partitionOf(cell.regionId)}</span>`, 'The partition of the region')}
      `}></versola-record-card>

      ${this.canManage ? html`
        <versola-danger-card heading="Delete cell" text="Removes the cell from the registry once its answers for moved-out users are handed to another cell of its partition. This can't be undone."
          actionLabel="Delete cell" .actionAriaLabel=${`Delete cell ${cell.id}`}
          .disabledReason=${cell.retirement ? 'The cell is being retired: cancel the retirement first.' : cell.state === 'closed' ? '' : 'Only a closed cell is deleted: close it first, once it holds no users.'}
          @action=${() => this.handleDeleteCell(cell)}></versola-danger-card>
        <versola-danger-card heading="The cell is lost" text="The cell is gone for good with its database. Deletes it although the directory still places users in it: they stay in the directory and cannot sign in, and their emails, phones and logins stay taken until they are released under Deleted cells. Not the way to retire a working cell."
          actionLabel="Delete as lost" .actionAriaLabel=${`Delete cell ${cell.id} as lost`}
          .disabledReason=${cell.state === 'closed' ? '' : 'Only a closed cell is deleted: close it first.'}
          @action=${() => this.handleDeleteLostCell(cell)}></versola-danger-card>` : ''}
    `;
  }

  private renderRecordPage(cell: CellStatus) {
    return html`
      <versola-record-header
        .crumbs=${[{ label: 'Cells', onSelect: () => this.closePanel() }, { label: cell.id }]}
        .heading=${cell.id} .recordId=${cell.id} idLabel="cell ID"
        .meta=${html`<span class="chip">Cell</span>${this.stateChip(cell)}`}
      ></versola-record-header>
      ${this.actionError ? html`<div class="banner warn" role="alert"><div class="banner-text"><div class="banner-title">${statusIcon('alert')}${this.actionError}</div></div></div>` : ''}
      <div class="record-page">${this.renderGroups(cell)}</div>
    `;
  }

  // ── editors ──

  private field(id: string, label: string, value: string, error: string, onInput: (value: string) => void, options: { placeholder?: string; hint?: string; mono?: boolean } = {}) {
    return html`
      <div class="form-group">
        <label for=${id}>${label}</label>
        <input type="text" id=${id} class="compact-input ${options.mono ? 'mono' : ''} ${error ? 'input-error' : ''}" .value=${value} autocomplete="off" spellcheck="false"
          aria-invalid=${error ? 'true' : nothing} aria-describedby=${error ? `${id}-error` : options.hint ? `${id}-hint` : nothing}
          placeholder=${options.placeholder ?? ''} @input=${(e: Event) => onInput((e.target as HTMLInputElement).value)} />
        ${error ? html`<div class="error-message" id="${id}-error" role="alert">${error}</div>` : options.hint ? html`<div class="hint" id="${id}-hint">${options.hint}</div>` : ''}
      </div>
    `;
  }

  private renderPlacementFields() {
    const text = STATES.find(option => option.id === this.draftState)!.text;
    return html`
      <div class="form-group">
        <label for="cell-state">State</label>
        <select id="cell-state" class="compact-input" .value=${this.draftState} aria-describedby="cell-state-hint"
          @change=${(e: Event) => this.draftState = (e.target as HTMLSelectElement).value as CellState}>
          ${STATES.map(option => html`<option value=${option.id} ?selected=${option.id === this.draftState}
            ?disabled=${option.id !== 'closed' && !!this.openCell?.retirement && this.editorMode === 'edit'}>${option.label}</option>`)}
        </select>
        <div class="hint" id="cell-state-hint">${this.editorMode === 'edit' && this.openCell?.retirement ? 'The cell is being retired and stays closed. Cancel the retirement to open it.' : text}</div>
      </div>
      ${this.field('cell-weight', 'Weight *', this.draftWeight, this.weightError, value => this.draftWeight = value,
        { hint: 'The share of new users among the open cells of the deployment. 0 takes none.' })}
    `;
  }

  private renderAddressFields() {
    const error = this.certificatesError;
    return html`
      ${this.field('cell-internal-url', 'Internal URL *', this.draftInternalUrl, this.internalUrlError, value => this.draftInternalUrl = value,
        { placeholder: 'http://auth-kz-1.internal:9003', hint: 'Where an edge sends the cell\'s token, PAR and userinfo calls.', mono: true })}
      ${this.field('cell-service-url', 'Service URL *', this.draftServiceUrl, this.serviceUrlError, value => this.draftServiceUrl = value,
        { placeholder: 'http://auth-kz-1.internal:9007', hint: 'The cell\'s additional listener, where central and an edge make their own calls to it. Never published.', mono: true })}
      ${this.field('cell-mtls-url', 'Mutual-TLS URL (Optional)', this.draftMtlsUrl, this.mtlsUrlError, value => this.draftMtlsUrl = value,
        { placeholder: 'https://auth-kz-1.internal:9008', hint: 'The cell\'s mutual-TLS listener, for the calls that present a client certificate.', mono: true })}
      <div class="form-group">
        <label for="cell-certificates">Pinned certificates (Optional)</label>
        <textarea id="cell-certificates" class="compact-input ${error ? 'input-error' : ''}" spellcheck="false" .value=${this.draftCertificates}
          aria-invalid=${error ? 'true' : nothing} aria-describedby=${error ? 'cell-certificates-error' : 'cell-certificates-hint'}
          placeholder="-----BEGIN CERTIFICATE-----" @input=${(e: Event) => this.draftCertificates = (e.target as HTMLTextAreaElement).value}></textarea>
        ${error ? html`<div class="error-message" id="cell-certificates-error" role="alert">${error}</div>`
          : html`<div class="hint" id="cell-certificates-hint">The leaf certificates of the cell's endpoints, PEM, one after another. Paste the new one beside the old one to replace a certificate without a gap.</div>`}
      </div>
    `;
  }

  private renderKeyFields() {
    const error = this.publicKeysError;
    return html`
      <div class="form-group">
        <label for="cell-public-keys">Public keys *</label>
        <textarea id="cell-public-keys" class="compact-input ${error ? 'input-error' : ''}" spellcheck="false" .value=${this.draftPublicKeys}
          aria-invalid=${error ? 'true' : nothing} aria-describedby=${error ? 'cell-public-keys-error' : 'cell-public-keys-hint'}
          placeholder='{"kty":"RSA","kid":"kz-1","n":"...","e":"AQAB"}' @input=${(e: Event) => this.draftPublicKeys = (e.target as HTMLTextAreaElement).value}></textarea>
        ${error ? html`<div class="error-message" id="cell-public-keys-error" role="alert">${error}</div>`
          : html`<div class="hint" id="cell-public-keys-hint">${PUBLIC_KEYS_HINT}</div>`}
      </div>
    `;
  }

  private renderCellEditor() {
    const mode = this.editorMode;
    return html`
      <form id="cell-editor" @submit=${this.handleSubmit} novalidate>
        ${this.formError ? html`<div class="editor-error" role="alert">${this.formError}</div>` : ''}
        ${mode === 'create' ? html`
          <div class="editor-box">
            <h3>Basics</h3>
            <p class="editor-sub">The ID is written in front of every value the cell issues, and the region is where its database is. Neither changes later.</p>
            ${this.field('cell-id', 'Cell ID *', this.draftId, this.idError, value => this.draftId = value, { placeholder: 'e.g. kz-1', hint: ID_RULE, mono: true })}
            <div class="form-group">
              <label for="cell-region">Region *</label>
              <select id="cell-region" class="compact-input" .value=${this.draftRegionId}
                @change=${(e: Event) => this.draftRegionId = (e.target as HTMLSelectElement).value}>
                ${this.regions.map(region => html`<option value=${region.id} ?selected=${region.id === this.draftRegionId}>${region.id} (partition ${region.partitionId})</option>`)}
              </select>
            </div>
          </div>
          <div class="editor-box">
            <h3>Addresses</h3>
            <p class="editor-sub">Where an edge reaches this cell's auth.</p>
            ${this.renderAddressFields()}
          </div>
          <div class="editor-box">
            <h3>Public keys</h3>
            <p class="editor-sub">Register the cell here before its auth is started: central takes a call to be the cell's only when it verifies with one of these keys.</p>
            ${this.renderKeyFields()}
          </div>
          <div class="editor-box">
            <h3>Placement</h3>
            <p class="editor-sub">A new cell starts closed: open it when it is ready to take users.</p>
            ${this.renderPlacementFields()}
          </div>
        ` : this.editGroup === 'placement' ? html`
          <div class="editor-box">
            <h3>Placement</h3>
            <p class="editor-sub">A cell in any state still serves the users it holds.</p>
            ${this.renderPlacementFields()}
          </div>
        ` : this.editGroup === 'keys' ? html`
          <div class="editor-box">
            <h3>Public keys</h3>
            <p class="editor-sub">The whole set the cell has from now on, not an addition: replace a key by pasting both for a while, then only the new one.</p>
            ${this.renderKeyFields()}
          </div>
        ` : html`
          <div class="editor-box">
            <h3>Addresses</h3>
            <p class="editor-sub">An edge picks the change up on its next configuration sync.</p>
            ${this.renderAddressFields()}
          </div>
        `}
      </form>
    `;
  }

  private renderRegionEditor() {
    return html`
      <form id="cell-editor" @submit=${this.handleSubmit} novalidate>
        ${this.formError ? html`<div class="editor-error" role="alert">${this.formError}</div>` : ''}
        <div class="editor-box">
          <h3>Region</h3>
          <p class="editor-sub">One metro, a failure domain: the cells and the edge sites of one place. The ID does not change later.</p>
          ${this.field('region-id', 'Region ID *', this.draftId, this.idError, value => this.draftId = value, { placeholder: 'e.g. almaty', hint: ID_RULE, mono: true })}
          ${this.partitions.length > 1 ? html`
            <div class="form-group">
              <label for="region-partition">Partition *</label>
              <select id="region-partition" class="compact-input" .value=${this.draftPartitionId} aria-describedby="region-partition-hint"
                @change=${(e: Event) => this.draftPartitionId = (e.target as HTMLSelectElement).value}>
                ${this.partitions.map(partition => html`<option value=${partition.id} ?selected=${partition.id === this.draftPartitionId}>${partition.id}</option>`)}
              </select>
              <div class="hint" id="region-partition-hint">A partition is one jurisdiction, with its own issuer, keys and directory. A deployment has one.</div>
            </div>` : ''}
        </div>
      </form>
    `;
  }

  private renderSitesEditor(region: Region) {
    const edges = this.ownEdges;
    return html`
      <form id="cell-editor" @submit=${this.handleSubmit} novalidate>
        ${this.formError ? html`<div class="editor-error" role="alert">${this.formError}</div>` : ''}
        <div class="editor-box">
          <h3>Edge sites</h3>
          <p class="editor-sub">Your own edges that run in ${region.id}. An edge looks for an open cell in its own region first. A partner's edge is in no region.</p>
          ${edges.length === 0 ? html`<p class="muted">No edges registered yet.</p>` : html`
            <div class="check-list" role="group" aria-label=${`Edges in ${region.id}`}>
              ${edges.map(edge => {
                const elsewhere = edge.regionId && edge.regionId !== region.id ? edge.regionId : '';
                return html`
                  <label class="check-row">
                    <input type="checkbox" .checked=${this.draftSites.includes(edge.id)}
                      @change=${(e: Event) => this.draftSites = (e.target as HTMLInputElement).checked ? [...this.draftSites, edge.id] : this.draftSites.filter(id => id !== edge.id)} />
                    <span class="mono">${edge.id}</span>
                    ${elsewhere ? html`<span class="muted">now in ${elsewhere}</span>` : ''}
                  </label>`;
              })}
            </div>`}
        </div>
      </form>
    `;
  }

  private renderPanel(cell: CellStatus | null) {
    const mode = this.editorMode;
    if (mode === 'view' && !cell) return '';
    const region = this.sitesRegion;
    const heading = mode === 'create' ? 'Register cell' : mode === 'region' ? 'Add region' : mode === 'sites' ? 'Edit edge sites'
      : mode === 'edit' ? (this.editGroup === 'placement' ? 'Edit placement' : this.editGroup === 'keys' ? 'Edit public keys' : 'Edit addresses') : cell!.id;
    const submitLabel = mode === 'create' ? 'Register cell' : mode === 'region' ? 'Add region' : mode === 'sites' ? 'Save edge sites'
      : this.editGroup === 'placement' ? 'Save placement' : this.editGroup === 'keys' ? 'Save public keys' : 'Save addresses';
    const parent = mode === 'edit' ? cell!.id : mode === 'sites' ? `Region ${region!.id}` : '';
    return html`
      <versola-side-panel open ?modal=${mode !== 'view'} .mode=${mode === 'view' ? 'view' : mode === 'create' || mode === 'region' ? 'create' : 'edit'}
        .heading=${heading} .kind=${mode === 'view' ? 'Cell' : ''} .recordId=${mode === 'view' ? cell!.id : ''} idLabel="cell ID"
        .parentLabel=${parent} .subtitle=${mode === 'create' ? 'The ID and the region are fixed once registered.' : ''}
        .meta=${cell && mode === 'view' ? this.stateChip(cell) : null}
        @close=${() => mode === 'view' ? this.closePanel() : this.cancelEditor()}
        @back=${() => this.cancelEditor()}
        @open-page=${() => dispatchRecordRoute(this, { layout: 'page' })}>
        <div class="record-compact">
          ${mode === 'view' ? this.renderGroups(cell!) : mode === 'region' ? this.renderRegionEditor() : mode === 'sites' ? this.renderSitesEditor(region!) : this.renderCellEditor()}
        </div>
        ${mode !== 'view' ? html`
          <div slot="footer">
            <button type="button" class="btn btn-secondary" @click=${() => this.cancelEditor()} ?disabled=${this.isSaving}>Cancel</button>
            <button type="submit" form="cell-editor" class="btn btn-primary" ?disabled=${this.isSaving}>${this.isSaving ? 'Saving…' : submitLabel}</button>
          </div>` : ''}
      </versola-side-panel>
    `;
  }

  private handleCreateClick() {
    dispatchRecordRoute(this, { id: null, edit: null, create: true, layout: null });
  }

  render() {
    const cell = this.openCell;
    const panel = this.renderPanel(cell);
    if (cell && this.route.layout === 'page') {
      return html`${this.renderRecordPage(cell)}${this.editorMode === 'view' ? '' : panel}${this.renderRebalanceDialog()}${this.renderDeleteDialog()}`;
    }

    const canRegister = this.canManage && this.regions.length > 0;
    return html`
      <content-header title="Cells" description="A cell is one auth deployment with its own database, holding a fixed set of users. Regions say where the cells and your edge sites are.">
        ${this.cells.length > 0 && canRegister ? html`
          <button slot="actions" class="btn btn-primary" @click=${this.handleCreateClick}>+ Register Cell</button>` : ''}
      </content-header>

      ${this.actionError ? html`<div class="banner warn" role="alert"><div class="banner-text"><div class="banner-title">${statusIcon('alert')}${this.actionError}</div></div></div>` : ''}

      ${this.isLoading ? html`
        <versola-loading-cards .count=${3}></versola-loading-cards>
      ` : this.errorMessage ? html`
        <versola-error-card heading="Could not load cells" .message=${this.errorMessage} @retry=${() => this.loadData()}></versola-error-card>
      ` : html`
        ${this.cells.length === 0 ? html`
          <versola-empty-state heading="No cells registered"
            text=${this.regions.length === 0 ? 'This installation runs as one auth deployment. Add a region below, then register the first cell.' : 'This installation runs as one auth deployment. Register a cell to describe it.'}>
            ${canRegister ? html`<button class="btn btn-primary" @click=${this.handleCreateClick}>+ Register Cell</button>` : ''}
          </versola-empty-state>
        ` : html`
          ${this.renderToolbar()}
          ${this.filteredCells.length === 0 ? html`<versola-empty-state heading="No cells match"></versola-empty-state>` : this.renderTable()}
        `}
        ${this.renderRetired()}
        ${this.cells.length > 0 ? html`<versola-user-moves id="user-moves" .cells=${this.cells} .canResolve=${this.canManageUsers} .filterTo=${this.movesFocus}></versola-user-moves>` : ''}
        ${this.renderRegions()}
      `}
      ${panel}
      ${this.renderRebalanceDialog()}${this.renderDeleteDialog()}
    `;
  }
}

declare global {
  interface HTMLElementTagNameMap {
    'versola-cells-list': VersolaCellsList;
  }
}
