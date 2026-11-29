import type { Cell, CellStatus, Region } from '../types';

/** What an operator types and sees when moving part of a cell (`POST /configuration/cells/rebalance`), checked where central checks it. */

/** The settings every cell of a partition has to agree on, by the names the cells report them under (`GET /cell/fingerprints`): what they
 *  are is told here, their values are never shown (a cell reports an opaque fingerprint). */
export const SETTING_LABELS: Record<string, string> = {
  'passwords-secret': 'the password secret',
  'password-hashing': 'the password hashing parameters',
  'refresh-tokens-secret': 'the refresh token secret',
  'sessions-secret': 'the session secret',
  'session-cookie-secret': 'the session cookie secret',
  'user-agent-cookie-secret': 'the device cookie secret',
  'antifraud-subject-secret': 'the antifraud subject secret',
  issuer: 'the issuer',
  'mutual-tls-external-url': 'the external mutual-TLS URL',
};

/** `the issuer, the password secret`: the settings by what they are, in the order given; a name this console does not know is shown as it is. */
export const settingsText = (names: string[]): string => names.map(name => SETTING_LABELS[name] ?? name).join(', ');

export const REBALANCE_COUNT_RULE = 'A whole number, 1 or more.';

/** `''` when `text` is a count of users to move out of a cell that holds `users`: a whole number of at least 1, and no more than the
 *  cell holds (central takes what it finds, but a count above the users is a mistake worth saying so). */
export function rebalanceCountError(text: string, users: number): string {
  const trimmed = text.trim();
  if (!/^\d+$/.test(trimmed) || Number(trimmed) < 1 || !Number.isSafeInteger(Number(trimmed))) return REBALANCE_COUNT_RULE;
  return Number(trimmed) > users ? `The cell holds ${users} user${users === 1 ? '' : 's'}.` : '';
}

/** The cells that may take users moved out of `from`: of its partition, open, and not `from` itself. */
export function rebalanceTargets(from: Cell, cells: CellStatus[], regions: Region[]): CellStatus[] {
  const partitionOf = (cell: Cell) => regions.find(region => region.id === cell.regionId)?.partitionId;
  const partition = partitionOf(from);
  return cells.filter(cell => cell.id !== from.id && cell.state === 'open' && partition !== undefined && partitionOf(cell) === partition);
}

/** What an operator is told of a refusal of central, from the status and the body (`{"error": code, "settings": [...]}`); `undefined`
 *  for a refusal this does not know, which the caller shows as the error's own message. */
export function rebalanceRefusalText(details: unknown): string | undefined {
  if (!details || typeof details !== 'object') return undefined;
  const { error, settings } = details as { error?: unknown; settings?: unknown };
  const names = Array.isArray(settings) ? settings.filter((name): name is string => typeof name === 'string') : [];
  switch (error) {
    case 'cell_unknown': return 'A cell of the request is not registered.';
    case 'same_cell': return 'Choose another cell than the one the users are moved out of.';
    case 'other_partition': return 'The target cell is in another partition.';
    case 'invalid_count': return REBALANCE_COUNT_RULE;
    case 'target_not_open': return 'No open cell takes the users: the target has to be open, or the partition needs an open cell with a weight above 0.';
    case 'rebalance_running': return 'Users are already being moved out of this cell. Stop that one first, or wait until it is done.';
    case 'drain_running': return 'This cell is being drained, which moves all its users.';
    case 'cell_settings_differ': return `The cells are not configured alike${names.length ? `: they differ in ${settingsText(names)}` : ''}. Users are not moved between them until they agree.`;
    case 'cell_unavailable': return 'A cell did not say what it is configured with, so nothing is started. Try again when it answers.';
    case 'rebalance_not_running': return 'This rebalance is not running any more.';
    default: return undefined;
  }
}

