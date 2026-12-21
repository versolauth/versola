import { describe, expect, it } from 'vitest';
import type { RetiredCell } from '../types';
import { heldUsersSentence, heldUsersText, roundedEstimate, usersEstimated, usersLeft } from './capped-users';
import { heldRetiredCells, releaseBlock, releaseDialogText, releaseFailureText, releasing } from './retired-cells';

const retired = (cellId: string, users: number, extra: Partial<RetiredCell> = {}): RetiredCell =>
  ({ cellId, retiredAt: '2026-12-01T10:00:00Z', users, usersMore: false, ...extra });

describe('retired cells', () => {
  it('lists only the deleted cells that still hold users', () => {
    expect(heldRetiredCells(undefined)).toEqual([]);
    expect(heldRetiredCells([retired('a', 0), retired('b', 3), retired('c', 0, { releaseOrderedAt: '2026-12-02T10:00:00Z' })]).map(cell => cell.cellId)).toEqual(['b']);
  });

  it('is releasing only when ordered and users are left', () => {
    expect(releasing(retired('a', 3))).toBe(false);
    expect(releasing(retired('a', 3, { releaseOrderedAt: '2026-12-02T10:00:00Z' }))).toBe(true);
    expect(releasing(retired('a', 0, { releaseOrderedAt: '2026-12-02T10:00:00Z' }))).toBe(false);
  });

  it('writes a capped count with a plus and a sentence with "more than"', () => {
    expect(heldUsersText(retired('a', 7))).toBe('7');
    expect(heldUsersText(retired('a', 10000, { usersMore: true }))).toBe('10,000+');
    expect(heldUsersSentence(retired('a', 1))).toBe('1 user');
    expect(heldUsersSentence(retired('a', 7))).toBe('7 users');
    expect(heldUsersSentence(retired('a', 10000, { usersMore: true }))).toBe('more than 10,000 users');
  });

  it('writes the estimate central has of a capped count as "about", rounded to three digits', () => {
    const estimated = { users: 10000, usersMore: true, usersEstimate: 2483117 };
    expect(roundedEstimate(2483117)).toBe(2480000);
    expect(roundedEstimate(83499)).toBe(83500);
    expect(roundedEstimate(10450)).toBe(10500);
    expect(heldUsersText(estimated)).toBe('about 2,480,000');
    expect(heldUsersSentence(estimated)).toBe('about 2,480,000 users');
    expect(usersEstimated(estimated)).toBe(true);
    expect(usersLeft(estimated)).toBe(2480000);
  });

  it('shows no estimate for an exact count, for a missing one, and for one that is not above the count', () => {
    expect(heldUsersText({ users: 340, usersMore: false, usersEstimate: 90000 })).toBe('340');
    expect(usersLeft({ users: 340, usersMore: false, usersEstimate: 90000 })).toBe(340);
    for (const usersEstimate of [undefined, null, 10000, 700]) {
      const capped = { users: 10000, usersMore: true, usersEstimate };
      expect(heldUsersText(capped)).toBe('10,000+');
      expect(heldUsersSentence(capped)).toBe('more than 10,000 users');
      expect(usersEstimated(capped)).toBe(false);
      expect(usersLeft(capped)).toBeUndefined();
    }
  });

  it('blocks a second order while releasing, and says why', () => {
    expect(releaseBlock(retired('a', 3))).toBe('');
    expect(releaseBlock(retired('a', 3, { releaseOrderedAt: '2026-12-02T10:00:00Z' }))).toContain('being released');
  });

  it('says plainly what the release does and that it cannot be undone', () => {
    const text = releaseDialogText(retired('a', 7));
    expect(text).toContain('The 7 users of this deleted cell are removed from the directory');
    expect(text).toContain('registered again, as new users with new ids');
    expect(text).toContain('Nothing of the old users can be restored');
    expect(text).toContain('restored from a backup');
    expect(text).toContain('will not come back');
    expect(releaseDialogText(retired('a', 1))).toContain('The 1 user of this deleted cell is removed');
    expect(releaseDialogText(retired('a', 10000, { usersMore: true }))).toContain('more than 10,000');
  });

  it('turns a 404 into a message about the id and any other failure into its own text', () => {
    expect(releaseFailureText({ status: 404, bodyText: 'topology_missing' })).toContain('not a deleted cell');
    expect(releaseFailureText(new Error('Boom'))).toBe('Boom');
    expect(releaseFailureText(undefined)).toBe('Failed to order the release');
  });
});
