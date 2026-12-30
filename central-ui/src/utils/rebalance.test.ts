import { describe, expect, it } from 'vitest';
import type { CellStatus, Region } from '../types';
import { REBALANCE_COUNT_RULE, moveRateText, placementRisks, rebalanceCountError, rebalanceRefusalText, rebalanceTargets, settingsText, timeLeftCappedText, timeLeftText } from './rebalance';

const cell = (id: string, regionId: string, state: CellStatus['state'] = 'open'): CellStatus =>
  ({ id, regionId, internalUrl: `http://${id}.internal`, serviceUrl: `http://${id}.internal:9007`, trustedCertificates: [], state, weight: 100, publicKeys: [], users: 0, usersMore: false, moving: 0 });
const regions: Region[] = [{ id: 'almaty', partitionId: 'kz' }, { id: 'astana', partitionId: 'kz' }, { id: 'tashkent', partitionId: 'uz' }];

describe('rebalance input', () => {
  it('accepts a whole number from 1 to the users the cell holds, and says what is wrong with anything else', () => {
    expect(rebalanceCountError('25', 100)).toBe('');
    expect(rebalanceCountError(' 100 ', 100)).toBe('');
    expect(rebalanceCountError('1', 1)).toBe('');
    for (const bad of ['', ' ', '0', '-3', '2.5', '1e3', 'ten', '1 2', '+4', '0x10']) expect(rebalanceCountError(bad, 100)).toBe(REBALANCE_COUNT_RULE);
    expect(rebalanceCountError('101', 100)).toBe('The cell holds 100 users.');
    expect(rebalanceCountError('2', 1)).toBe('The cell holds 1 user.');
    expect(rebalanceCountError('99999999999999999999', 100)).toBe(REBALANCE_COUNT_RULE);
  });

  it('does not compare the count with the users of a cell that holds more than were counted, and still checks its form', () => {
    expect(rebalanceCountError('25000', 10000, true)).toBe('');
    expect(rebalanceCountError('25000', 10000, false)).toBe('The cell holds 10000 users.');
    for (const bad of ['', '0', '2.5', 'ten']) expect(rebalanceCountError(bad, 10000, true)).toBe(REBALANCE_COUNT_RULE);
  });

  it('says when the time left of a drain of a capped cell appears', () => {
    expect(timeLeftCappedText(10000)).toBe('The time left appears once fewer than 10,000 users are left.');
  });

  it('offers the open cells of the partition but the cell itself, and no cell of another partition', () => {
    const from = cell('kz-1', 'almaty');
    const cells = [from, cell('kz-2', 'astana'), cell('kz-3', 'astana', 'closed'), cell('kz-4', 'astana', 'draining'), cell('uz-1', 'tashkent')];
    expect(rebalanceTargets(from, cells, regions).map(target => target.id)).toEqual(['kz-2']);
    expect(rebalanceTargets(cell('xx-1', 'nowhere'), [...cells, cell('xx-1', 'nowhere')], regions)).toEqual([]);
  });

  it('names the settings by what they are, and a setting it does not know as it is', () => {
    expect(settingsText(['issuer', 'passwords-secret'])).toBe('the issuer, the password secret');
    expect(settingsText(['something-new'])).toBe('something-new');
    expect(settingsText([])).toBe('');
  });

  it('turns each refusal of central into a sentence, and leaves one it does not know to the caller', () => {
    expect(rebalanceRefusalText({ error: 'cell_settings_differ', settings: ['issuer'] })).toContain('differ in the issuer');
    expect(rebalanceRefusalText({ error: 'cell_settings_differ' })).not.toContain('differ in');
    expect(rebalanceRefusalText({ error: 'cell_unavailable' })).toContain('did not say what it is configured with');
    expect(rebalanceRefusalText({ error: 'rebalance_running' })).toContain('already being moved');
    expect(rebalanceRefusalText({ error: 'drain_running' })).toContain('being drained');
    expect(rebalanceRefusalText({ error: 'target_not_open' })).toContain('No open cell');
    expect(rebalanceRefusalText({ error: 'something_else' })).toBeUndefined();
    expect(rebalanceRefusalText('text')).toBeUndefined();
    expect(rebalanceRefusalText(null)).toBeUndefined();
    // a setting name that is not a string is not shown
    expect(rebalanceRefusalText({ error: 'cell_settings_differ', settings: [1, 'issuer'] })).toContain('the issuer');
  });
});

describe('placement risks', () => {
  const kz1 = cell('kz-1', 'almaty');
  const kz2 = cell('kz-2', 'astana');
  const uz1 = cell('uz-1', 'tashkent');

  it('warns when the cell is the last open one with a weight of its partition and will not be, and not when another is', () => {
    expect(placementRisks(kz1, { ...kz1, state: 'closed' }, [kz1, uz1], regions)).toEqual({ closesSignIn: true, drains: false });
    expect(placementRisks(kz1, { ...kz1, weight: 0 }, [kz1, uz1], regions).closesSignIn).toBe(true);
    // a cell of another partition does not take this partition's sign-ins
    expect(placementRisks(kz1, { ...kz1, state: 'closed' }, [kz1, kz2], regions).closesSignIn).toBe(false);
    // another cell of the partition is open but has no weight, or is not open: it takes none either
    expect(placementRisks(kz1, { ...kz1, state: 'closed' }, [kz1, { ...kz2, weight: 0 }], regions).closesSignIn).toBe(true);
    expect(placementRisks(kz1, { ...kz1, state: 'closed' }, [kz1, { ...kz2, state: 'draining' }], regions).closesSignIn).toBe(true);
    // a cell that took none before takes none after
    expect(placementRisks({ ...kz1, state: 'closed' }, { ...kz1, state: 'draining' }, [{ ...kz1, state: 'closed' }], regions).closesSignIn).toBe(false);
    // a change of weight that keeps it taking sign-ins is no risk
    expect(placementRisks(kz1, { ...kz1, weight: 10 }, [kz1], regions)).toEqual({ closesSignIn: false, drains: false });
  });

  it('warns that draining moves every user, once, when the cell becomes draining', () => {
    expect(placementRisks(kz1, { ...kz1, state: 'draining' }, [kz1, kz2], regions)).toEqual({ closesSignIn: false, drains: true });
    expect(placementRisks({ ...kz1, state: 'draining' }, { ...kz1, state: 'draining', weight: 5 }, [kz1, kz2], regions).drains).toBe(false);
  });
});

describe('the time a drain or a rebalance has left', () => {
  it('is the users left over the rate, in the unit that reads best', () => {
    expect(timeLeftText(30, 60)).toBe('less than a minute left at the current rate');
    expect(timeLeftText(340, 120)).toBe('about 3 min left at the current rate');
    expect(timeLeftText(1200, 10)).toBe('about 2 h left at the current rate');
    expect(timeLeftText(1_000_000, 600)).toBe('about 28 h left at the current rate');
    expect(timeLeftText(10_000_000, 600)).toBe('about 12 days left at the current rate');
  });

  it('says nothing when the rate is unknown, not positive or not a number, or when nobody is left', () => {
    expect(timeLeftText(500, undefined)).toBe('');
    expect(timeLeftText(500, 0)).toBe('');
    expect(timeLeftText(500, -4)).toBe('');
    expect(timeLeftText(500, Number.NaN)).toBe('');
    expect(timeLeftText(500, Number.POSITIVE_INFINITY)).toBe('');
    expect(timeLeftText(0, 60)).toBe('');
    expect(timeLeftText(-1, 60)).toBe('');
  });

  it('shows the rate with a decimal below ten users a minute, and none above', () => {
    expect(moveRateText(120.4)).toBe('about 120 users a minute');
    expect(moveRateText(0.5)).toBe('about 0.5 users a minute');
    expect(moveRateText(1)).toBe('about 1 user a minute');
    expect(moveRateText(undefined)).toBe('');
    expect(moveRateText(0)).toBe('');
  });
});
