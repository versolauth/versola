import type { RetiredCell } from '../types';

/** The deleted cells (`retiredCells` of the topology) whose users the directory still places in them. A cell with no users left is of no interest to
 *  an operator: nothing is held, nothing to release. */
export const heldRetiredCells = (retired: RetiredCell[] | undefined): RetiredCell[] =>
  (retired ?? []).filter(cell => cell.users > 0);

/** Whether the release of the addresses was ordered and is not finished: central removes the users in batches, and `users` goes down to 0. */
export const releasing = (cell: Pick<RetiredCell, 'releaseOrderedAt' | 'users'>): boolean => Boolean(cell.releaseOrderedAt) && cell.users > 0;

/** "3", or "10,000+" when central counted no further than its cap and there are more. */
export const heldUsersText = (cell: Pick<RetiredCell, 'users' | 'usersMore'>): string =>
  cell.usersMore ? `${cell.users.toLocaleString('en-US')}+` : String(cell.users);

/** "1 user" / "3 users" / "more than 10,000 users", for a sentence. */
export const heldUsersSentence = (cell: Pick<RetiredCell, 'users' | 'usersMore'>): string =>
  cell.usersMore ? `more than ${cell.users.toLocaleString('en-US')} users` : `${cell.users} user${cell.users === 1 ? '' : 's'}`;

/** Why the release cannot be ordered now; empty when it can. */
export const releaseBlock = (cell: Pick<RetiredCell, 'releaseOrderedAt' | 'users'>): string =>
  releasing(cell) ? 'The addresses are being released. The list shrinks as the users are removed.' : '';

/** The confirmation of "Release addresses": what is removed, what becomes possible, and that it cannot be undone. */
export function releaseDialogText(cell: Pick<RetiredCell, 'users' | 'usersMore'>): string {
  const one = !cell.usersMore && cell.users === 1;
  const who = cell.usersMore ? 'The users of this deleted cell (more than 10,000)' : one ? 'The 1 user of this deleted cell' : `The ${cell.users} users of this deleted cell`;
  return `${who} ${one ? 'is' : 'are'} removed from the directory. Their emails, phones and logins can then be registered again, as new users with new ids. `
    + 'Nothing of the old users can be restored afterwards, even if the database of the cell is found or restored from a backup. '
    + 'Use this only when the data of the cell will not come back.';
}

/** What an operator is told when central refuses: `404` (a plain-text `topology_missing`) is an id that is not, or no longer, a deleted cell. */
export function releaseFailureText(error: unknown): string {
  const { status, bodyText } = (error ?? {}) as { status?: number; bodyText?: string };
  if (status === 404) return 'This is not a deleted cell any more. The list is read again.';
  return error instanceof Error && error.message ? error.message : bodyText || 'Failed to order the release';
}
