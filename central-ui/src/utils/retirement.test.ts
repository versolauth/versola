import { describe, expect, it } from 'vitest';
import type { CellRetirement, CellStatus, Region } from '../types';
import { heirCandidates, retirementFailureText, retirementPercent, retirementProgressText, retirementRefusalText, RETIREMENT_FAILURES } from './retirement';

const retirement = (copied: number, total: number | null): CellRetirement =>
  ({ id: 'r1', heir: 'b', state: 'running', copied, total, failure: null, startedAt: '2026-11-29T10:00:00Z', updatedAt: '2026-11-29T10:01:00Z' });
const cell = (id: string, regionId: string, extra: Partial<CellStatus> = {}): CellStatus =>
  ({ id, regionId, internalUrl: `http://${id}.internal`, serviceUrl: `http://${id}.internal:9007`, trustedCertificates: [], state: 'closed', weight: 0, publicKeys: [], users: 0, usersMore: false, moving: 0, ...extra });
const regions: Region[] = [{ id: 'almaty', partitionId: 'kz' }, { id: 'tashkent', partitionId: 'uz' }];

describe('retirement text', () => {
  it('labels every closed failure code and never shows an unknown code', () => {
    for (const code of Object.keys(RETIREMENT_FAILURES)) expect(retirementFailureText(code)).toBe(RETIREMENT_FAILURES[code]);
    expect(retirementFailureText('something_new')).toBe('The retirement failed.');
    expect(retirementFailureText('something_new')).not.toContain('something_new');
    expect(retirementFailureText(null)).toBe('');
  });

  it('says how far the copy is, with or without a total', () => {
    expect(retirementProgressText(retirement(120, 400))).toBe('120 of 400 copied');
    expect(retirementProgressText(retirement(7, null))).toBe('7 copied');
    expect(retirementPercent(retirement(100, 400))).toBe(25);
    expect(retirementPercent(retirement(1, 3))).toBe(33);
    expect(retirementPercent(retirement(5, null))).toBeNull();
    expect(retirementPercent(retirement(0, 0))).toBe(100);
    expect(retirementPercent(retirement(9, 4))).toBe(100);
  });

  it('offers as heir the other cells of the partition that are not being retired', () => {
    const cells = [cell('a', 'almaty'), cell('b', 'almaty'), cell('c', 'almaty', { retirement: retirement(0, 1) }), cell('d', 'tashkent')];
    expect(heirCandidates(cells[0], cells, regions).map(candidate => candidate.id)).toEqual(['b']);
  });

  it('knows the refusal of an unavailable cell and no other', () => {
    expect(retirementRefusalText({ error: 'cell_unavailable' })).toMatch(/did not say/);
    expect(retirementRefusalText({ error: 'other' })).toBeUndefined();
    expect(retirementRefusalText(undefined)).toBeUndefined();
  });
});
