import type { CellMoveBlockers, UserMove, UserMoveError, UserMovePhase, UserMoveReason } from '../types';
import { settingsText } from './rebalance';

/** The phases of a move in the order it passes them; `failed` is a move abandoned before the directory was changed. */
export const MOVE_PHASES: Array<{ id: UserMovePhase; label: string; text: string }> = [
  { id: 'leaving', label: 'Leaving', text: 'The old cell is told the user is leaving and answers temporarily unavailable for them.' },
  { id: 'exported', label: 'Exported', text: 'The user\'s data is read from the old cell as one sealed envelope.' },
  { id: 'arrived', label: 'Arrived', text: 'The new cell holds the data; the directory still names the old cell.' },
  { id: 'flipped', label: 'Flipped', text: 'The directory names the new cell. The old cell does not serve the user until it completes.' },
  { id: 'kept', label: 'Kept', text: 'The new cell holds the user and serves them. The old cell still has its copy to drop.' },
  { id: 'done', label: 'Done', text: 'The old cell dropped what it held.' },
  { id: 'abandoning', label: 'Abandoning', text: 'The move is being undone: the new cell forgets the user and the old cell serves them again.' },
  { id: 'failed', label: 'Failed', text: 'Abandoned before the directory was changed: the old cell serves the user again.' },
];

export const MOVE_REASONS: Record<UserMoveReason, string> = {
  admin: 'Requested by an administrator',
  drain: 'Draining the cell',
  rebalance: 'Moving part of the cell',
};

/** The closed set of codes a move records as its `error`: what central says went wrong, never what a cell answered. */
export const MOVE_ERRORS: Record<UserMoveError, string> = {
  depart_failed: 'The old cell could not be told the user is leaving.',
  depart_busy: 'The old cell was still finishing a change of the user, so the move could not begin. Central tries again.',
  source_lacks_user: 'The old cell does not hold this user.',
  export_failed: 'The user\'s data could not be read from the old cell.',
  arrive_failed: 'The new cell did not accept the user\'s data.',
  target_has_user: 'The new cell already has this user or one of their identifiers.',
  user_gone: 'The directory no longer names the old cell for this user: it was deleted or moved.',
  flip_failed: 'The directory could not be switched to the new cell. Central retries until it succeeds.',
  complete_failed: 'The old cell could not drop the user\'s data. Central retries until it succeeds.',
  source_changed: 'The user\'s data kept changing in the old cell while it was being carried.',
  departure_exists: 'The old cell already has another move of this user under way.',
  arrive_rejected: 'The new cell refused the user\'s data.',
  arrive_too_large: 'The new cell says the user\'s data is larger than a cell accepts (1 MiB; this is not a setting). Reduce the user\'s passkeys, roles or other core data, then move the user again.',
  arrive_blocked: 'Something between central and the cell refused the size of the request; check the body-size limit on that path (arrivals are up to 3 MiB).',
  // devices and the refresh tokens and sessions that can be rebuilt are left out of what is carried when it is too large, so what remains is the user\'s own data
  export_too_large: 'The user\'s data is larger than a cell accepts (1 MiB; this is not a setting), even with the devices left out. What is left is passkeys, roles or other core data: reduce it, then move the user again.',
  envelope_busy: 'A cell was busy with the user\'s data (it is being read or taken in). Central waits a moment and tries again; this does not count as a failed attempt.',
  cell_timeout: 'A cell did not answer in time. Central tries again.',
  invalid_document: 'The new cell does not know a tenant, role or client the user\'s data names.',
  keep_failed: 'The new cell could not be told the move is final. Central retries until it succeeds.',
  cell_unavailable: 'A cell of the move is not registered or its address is not usable.',
  claim_released: 'The old cell has no such user: the directory held the address of a registration that never finished, and it was released.',
};

/** The codes of `MOVE_ERRORS` that trying again does not change: the move is abandoned at the first one (`MoveError.permanent` in central), and a drain
 *  or a rebalance of the cell does not get past the user. `invalid_document` is the one that can be repaired (create the role, client or scope the
 *  new cell lacks) and is counted with them for a drain. */
export const BLOCKING_MOVE_ERRORS: UserMoveError[] = ['export_too_large', 'arrive_too_large', 'arrive_blocked', 'target_has_user', 'arrive_rejected', 'invalid_document'];

/** `N users cannot be moved: <why>`: what a cell's card says of the users a drain or a rebalance cannot move out. `why` is the reason of the first of
 *  them, with the others' when they differ. */
export function moveBlockersText(blockers: CellMoveBlockers | undefined): string {
  if (!blockers || blockers.users <= 0) return '';
  const reasons = Array.from(new Set(blockers.first.map(blocker => errorLabel(blocker.error))));
  const count = `${blockers.users} user${blockers.users === 1 ? '' : 's'} cannot be moved`;
  return reasons.length ? `${count}: ${reasons.join(' ')}` : count;
}

/** What `POST /users/moves/resolve` is for: a move parked at `flipped` because the new cell keeps saying it has no arrival of the move to keep. */
export const moveParked = (move: UserMove): boolean => move.phase === 'flipped' && move.error === 'keep_failed';

export type ResolveAction = 'redeliver' | 'retry';

/** What an operator is told of each refusal of `POST /users/move` and `POST /users/moves/resolve`, by the closed code central answers with in `error`.
 *  The list is that of `MoveRefusal` in central (`UserMoveService.scala`). */
export const MOVE_REFUSALS: Record<string, string> = {
  user_not_found: 'No user has this ID.',
  user_without_cell: 'The directory places this user in no cell, so there is nothing to move it from.',
  source_cell_not_registered: 'The cell the user is in is not registered any more.',
  target_cell_not_registered: 'The target cell is not registered.',
  same_cell: 'The user is already in this cell. Choose another one.',
  other_partition: 'The target cell is in another partition. A user is moved within its partition.',
  target_cell_draining: 'The target cell is being drained: it takes no users. Choose another cell.',
  target_cell_retiring: 'The target cell is being retired and is about to be deleted. Choose another cell.',
  move_in_progress: 'A move of this user is already in progress. Wait until it is done or has failed.',
  cell_settings_differ: 'The two cells are not configured alike, so the user is not moved between them until they agree.',
  cell_unavailable: 'A cell did not say what it is configured with, so the move was not started. Try again when it answers.',
  move_not_found: 'This user has no move.',
  move_changed: 'The user\'s move is not the one shown: it finished or was replaced. Refresh the list.',
  move_not_parked: 'This move is not parked: central is still trying it. Nothing to do yet.',
  arrival_discarded: 'The new cell discarded the arrival of this move for good, so the rows cannot be delivered again. Fix the new cell, then use Try now.',
  redelivery_failed: 'The rows could not be delivered again. The move stays as it was; look at the cells and try again.',
};

export function moveRefusalText(details: unknown): string | undefined {
  if (!details || typeof details !== 'object') return undefined;
  const { error, settings, reason } = details as { error?: unknown; settings?: unknown; reason?: unknown };
  if (typeof error !== 'string') return undefined;
  const base = MOVE_REFUSALS[error];
  if (!base) return undefined;
  if (error === 'cell_settings_differ' && Array.isArray(settings) && settings.length) {
    return `The two cells are not configured alike (they differ in ${settingsText(settings.filter((name): name is string => typeof name === 'string'))}), so the user is not moved between them until they agree.`;
  }
  if (error === 'redelivery_failed' && typeof reason === 'string' && reason in MOVE_ERRORS) {
    return `The rows could not be delivered again: ${errorLabel(reason as UserMoveError)} The move stays as it was.`;
  }
  return base;
}

export const phaseLabel = (phase: UserMovePhase): string => MOVE_PHASES.find(entry => entry.id === phase)?.label ?? phase;

export const reasonLabel = (reason: UserMoveReason): string => MOVE_REASONS[reason] ?? reason;

export const errorLabel = (code: UserMoveError): string => MOVE_ERRORS[code] ?? code;

/** A move that has not reached `done` or `failed`; the user's changes are refused meanwhile. */
export const moveUnfinished = (move: UserMove): boolean => move.phase !== 'done' && move.phase !== 'failed';
