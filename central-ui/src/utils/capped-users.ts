/** A number of users that central counted no further than a cap (10,000): `usersMore` says there are more than `users`. An exact count of a large cell
 *  would load the directory's database. Past the cap central may add `usersEstimate`: about how many there are, from the statistics of that database,
 *  which lag behind after many users changed cell. The estimate is for reading only; nothing is checked against it. */
export interface CappedUsers {
  users: number;
  usersMore: boolean;
  usersEstimate?: number | null;
}

/** The estimate to three significant digits (2,483,117 → 2,480,000): it is not exact, and should not look it. */
export const roundedEstimate = (estimate: number): number => {
  const step = 10 ** Math.max(0, Math.floor(Math.log10(estimate)) - 2);
  return Math.round(estimate / step) * step;
};

/** The estimate of a capped count as a number to show, or `undefined` when there is none. */
const shownEstimate = (cell: CappedUsers): number | undefined =>
  cell.usersMore && typeof cell.usersEstimate === 'number' && cell.usersEstimate > cell.users ? roundedEstimate(cell.usersEstimate) : undefined;

/** Whether the number shown for the cell is central's estimate and not a count. */
export const usersEstimated = (cell: CappedUsers): boolean => shownEstimate(cell) !== undefined;

/** "3"; past central's cap "about 83,000" when it has an estimate, and "10,000+" when it has none. */
export const heldUsersText = (cell: CappedUsers): string => {
  const estimate = shownEstimate(cell);
  if (estimate !== undefined) return `about ${estimate.toLocaleString('en-US')}`;
  return cell.usersMore ? `${cell.users.toLocaleString('en-US')}+` : String(cell.users);
};

/** "1 user" / "3 users" / "about 83,000 users" / "more than 10,000 users", for a sentence. */
export const heldUsersSentence = (cell: CappedUsers): string => {
  const estimate = shownEstimate(cell);
  if (estimate !== undefined) return `about ${estimate.toLocaleString('en-US')} users`;
  return cell.usersMore ? `more than ${cell.users.toLocaleString('en-US')} users` : `${cell.users} user${cell.users === 1 ? '' : 's'}`;
};

/** The users left to move out of a draining cell, for the time left: the count, the estimate past the cap, `undefined` when neither is known. */
export const usersLeft = (cell: CappedUsers): number | undefined => (cell.usersMore ? shownEstimate(cell) : cell.users);
