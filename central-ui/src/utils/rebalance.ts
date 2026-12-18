import type { Cell, CellStatus, Region } from '../types';
import { heldUsersSentence } from './capped-users';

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
 *  cell holds (central takes what it finds, but a count above the users is a mistake worth saying so). When the cell holds more than it was counted
 *  (`usersMore`) the number of users is not known, so only central checks the count against it. */
export function rebalanceCountError(text: string, users: number, usersMore = false): string {
  const trimmed = text.trim();
  if (!/^\d+$/.test(trimmed) || Number(trimmed) < 1 || !Number.isSafeInteger(Number(trimmed))) return REBALANCE_COUNT_RULE;
  return !usersMore && Number(trimmed) > users ? `The cell holds ${heldUsersSentence({ users, usersMore })}.` : '';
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
    // the codes of a refused change of the topology; central says why in the body, which the screens that show it keep as it is
    case 'topology_invalid': return 'The change is not valid.';
    case 'topology_missing': return 'What the change names is not registered.';
    case 'topology_conflict': return 'The change conflicts with what is registered.';
    case 'rebalance_not_running': return 'This rebalance is not running any more.';
    default: return undefined;
  }
}


/** What saving the placement of an existing cell does that cannot be taken back, from the cell as it is and as it will be:
 *  - `closesSignIn`: it is the last open cell with a weight above 0 of its partition, and will not be one (central starts new sign-ins only in such a cell);
 *  - `drains`: it becomes `draining`, which moves every user of the cell out. */
export function placementRisks(existing: Cell, next: Cell, cells: Cell[], regions: Region[]): { closesSignIn: boolean; drains: boolean } {
  const partitionOf = (cell: Cell) => regions.find(region => region.id === cell.regionId)?.partitionId;
  const takesSignIn = (cell: Cell) => cell.state === 'open' && cell.weight > 0;
  const partition = partitionOf(existing);
  const others = cells.filter(cell => cell.id !== existing.id && partitionOf(cell) === partition);
  const closesSignIn = takesSignIn(existing) && !takesSignIn(next) && !others.some(takesSignIn);
  return { closesSignIn, drains: next.state === 'draining' && existing.state !== 'draining' };
}

/** `about 3 h left at the current rate`: how long the `remaining` users take at `perMinute` users a minute; `''` when the rate is unknown (central
 *  leaves it out when nobody left the cell lately) or there is nobody left, so that nothing is promised from nothing. */
export function timeLeftText(remaining: number, perMinute: number | undefined): string {
  if (perMinute === undefined || !Number.isFinite(perMinute) || perMinute <= 0 || !Number.isFinite(remaining) || remaining <= 0) return '';
  const minutes = remaining / perMinute;
  if (minutes < 1) return 'less than a minute left at the current rate';
  if (minutes < 60) return `about ${Math.round(minutes)} min left at the current rate`;
  const hours = minutes / 60;
  if (hours < 48) return `about ${Math.round(hours)} h left at the current rate`;
  return `about ${Math.round(hours / 24)} days left at the current rate`;
}

/** `about 120 users a minute`, with a decimal below ten; `''` when the rate is unknown. */
/** Why no time is estimated for a drain of a cell that holds more users than were counted: the users left are not known until they are fewer than the cap. */
export const timeLeftCappedText = (cap: number): string =>
  `The time left appears once fewer than ${cap.toLocaleString('en-US')} users are left.`;

export function moveRateText(perMinute: number | undefined): string {
  if (perMinute === undefined || !Number.isFinite(perMinute) || perMinute <= 0) return '';
  const shown = perMinute < 10 ? (Math.round(perMinute * 10) / 10).toString() : Math.round(perMinute).toString();
  return `about ${shown} user${shown === '1' ? '' : 's'} a minute`;
}
