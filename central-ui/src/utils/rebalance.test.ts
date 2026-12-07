import { describe, expect, it } from 'vitest';
import type { CellStatus, Region } from '../types';
import { REBALANCE_COUNT_RULE, rebalanceCountError, rebalanceRefusalText, rebalanceTargets, settingsText } from './rebalance';

const cell = (id: string, regionId: string, state: CellStatus['state'] = 'open'): CellStatus =>
  ({ id, regionId, internalUrl: `http://${id}.internal`, trustedCertificates: [], state, weight: 100, publicKeys: [], users: 0, moving: 0 });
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
