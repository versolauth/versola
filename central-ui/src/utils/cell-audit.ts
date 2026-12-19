import type { CellAuditHistory, CellStatus } from '../types';

/** The audit log does not travel with a user that is moved: what happened to them before the move stays in the cell they left, in that
 *  cell's database, until the audit retention ends. Deleting the cell destroys it, so the console asks before. */

/** Whether deleting `cell` destroys audit history that exists nowhere else. */
export const holdsAuditHistory = (cell: Pick<CellStatus, 'auditHistory'>): boolean => Boolean(cell.auditHistory && cell.auditHistory.users > 0);

/** "3 users", or "more than 10,000 users" when central read no further than its cap and there were more. */
export const auditUsersText = (count: number, more: boolean): string =>
  more ? `more than ${count.toLocaleString('en-US')} users` : `${count} user${count === 1 ? '' : 's'}`;

/** What the operator is told before the delete: how many users, and until when the history would have been kept. `time` writes an instant. */
export function auditHistoryWarning(history: CellAuditHistory, time: (at: string) => string): { title: string; text: string; acknowledgement: string } {
  return {
    title: 'The cell holds the audit history of users that moved out of it',
    text: `The activity of ${auditUsersText(history.users, history.more)} before they moved out of this cell is stored in its database and nowhere else. Deleting the cell deletes it, `
      + `although it would be kept until ${time(history.keptUntil)}. Their Activity tab will then say that the cell was deleted and that part of the history is gone for good.`,
    acknowledgement: `Delete the audit history of ${auditUsersText(history.users, history.more)} with the cell`,
  };
}

/** What an operator is told when central refuses the delete because of such history (`409 {"error": "cell_holds_audit", users, keptUntil}`), from the
 *  body; `undefined` for any other refusal. This happens when a user moved out after the cell was read. */
export function auditRefusalText(details: unknown, time: (at: string) => string): string | undefined {
  if (!details || typeof details !== 'object') return undefined;
  const { error, users: count, more, keptUntil } = details as { error?: unknown; users?: unknown; more?: unknown; keptUntil?: unknown };
  if (error !== 'cell_holds_audit') return undefined;
  const history = typeof count === 'number' && typeof keptUntil === 'string' ? ` The audit history of ${auditUsersText(count, more === true)} would be lost, kept until ${time(keptUntil)}.` : '';
  return `The cell holds audit history that is not confirmed for deletion.${history} Close this dialog and choose Delete cell again to confirm it.`;
}
