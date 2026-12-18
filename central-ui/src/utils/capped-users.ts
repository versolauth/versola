/** A number of users that central counted no further than a cap (10,000): `usersMore` says there are more than `users`. An exact count of a large cell
 *  would load the directory's database, and an operator only needs to know that it is large. */
export interface CappedUsers {
  users: number;
  usersMore: boolean;
}

/** "3", or "10,000+" when central counted no further than its cap and there are more. */
export const heldUsersText = (cell: CappedUsers): string =>
  cell.usersMore ? `${cell.users.toLocaleString('en-US')}+` : String(cell.users);

/** "1 user" / "3 users" / "more than 10,000 users", for a sentence. */
export const heldUsersSentence = (cell: CappedUsers): string =>
  cell.usersMore ? `more than ${cell.users.toLocaleString('en-US')} users` : `${cell.users} user${cell.users === 1 ? '' : 's'}`;
