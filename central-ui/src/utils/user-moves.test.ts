import { describe, expect, it } from 'vitest';
import type { UserMove } from '../types';
import { MOVE_ERRORS, MOVE_PHASES, MOVE_REASONS, MOVE_REFUSALS, errorLabel, moveBlockersText, moveParked, moveRefusalText, moveUnfinished, phaseLabel, reasonLabel } from './user-moves';

const move = (phase: UserMove['phase']): UserMove => ({
  userId: 'u', from: 'kz-1', to: 'kz-2', phase, reason: 'admin', moveId: 'm-1', startedAt: '2026-11-20T10:00:00Z', updatedAt: '2026-11-20T10:00:05Z', attempts: 0,
});

describe('user moves', () => {
  it('labels every phase, reason and error code the API knows, and falls back to the code for one it does not', () => {
    expect(MOVE_PHASES.map(phase => phase.id)).toEqual(['leaving', 'exported', 'arrived', 'flipped', 'kept', 'done', 'abandoning', 'failed']);
    expect(Object.keys(MOVE_REASONS)).toEqual(['admin', 'drain', 'rebalance']);
    expect(phaseLabel('flipped')).toBe('Flipped');
    expect(reasonLabel('drain')).toBe('Draining the cell');
    expect(errorLabel('target_has_user')).toContain('already has this user');
    expect(errorLabel('depart_busy')).toContain('still finishing a change');
    expect(reasonLabel('rebalance')).toBe('Moving part of the cell');
    expect(errorLabel('claim_released')).toContain('never finished');
    // both say that the limit is not a setting; the export no longer carries devices, so it names what is left and does not tell the operator to revoke sessions
    for (const code of ['arrive_too_large', 'export_too_large'] as const) {
      expect(errorLabel(code)).toContain('larger than a cell accepts');
      expect(errorLabel(code)).toContain('passkeys, roles');
      expect(errorLabel(code)).not.toContain('Revoke');
    }
    expect(errorLabel('arrive_blocked')).toContain('body-size limit');
    expect(errorLabel('arrive_blocked')).toContain('3 MiB');
    expect(phaseLabel('later' as never)).toBe('later');
  });

  it('treats a move as unfinished until it is done or failed', () => {
    expect(['leaving', 'exported', 'arrived', 'flipped', 'kept', 'abandoning'].map(phase => moveUnfinished(move(phase as UserMove['phase'])))).toEqual([true, true, true, true, true, true]);
    expect(moveUnfinished(move('done'))).toBe(false);
    expect(moveUnfinished(move('failed'))).toBe(false);
  });

  // The codes of `MoveError` in central (`central/src/main/scala/versola/central/users/UserMove.scala`, the object MoveError, `all`), copied by hand:
  // a code the back end can put in a move's `error` that has no text here is shown to the operator as the bare code.
  const BACK_END_MOVE_ERRORS = [
    'claim_released', 'depart_failed', 'depart_busy', 'source_lacks_user', 'export_failed', 'arrive_failed', 'arrive_too_large', 'arrive_blocked',
    'export_too_large', 'envelope_busy', 'cell_timeout', 'target_has_user', 'user_gone', 'flip_failed', 'complete_failed', 'cell_unavailable',
    'departure_exists', 'arrive_rejected', 'invalid_document', 'source_changed', 'keep_failed',
  ];

  // The `code` of every case of `MoveRefusal` in central (`UserMoveService.scala`), the answers of `POST /users/move` and `POST /users/moves/resolve`.
  const BACK_END_MOVE_REFUSALS = [
    'user_not_found', 'user_without_cell', 'source_cell_not_registered', 'target_cell_not_registered', 'same_cell', 'other_partition', 'target_cell_draining',
    'target_cell_retiring', 'move_in_progress', 'cell_settings_differ', 'cell_unavailable', 'move_not_found', 'move_changed', 'move_not_parked',
    'arrival_discarded', 'redelivery_failed',
  ];

  it('has a text for every move error code central can set, and no text for one it cannot', () => {
    expect(Object.keys(MOVE_ERRORS).sort()).toEqual([...BACK_END_MOVE_ERRORS].sort());
    for (const code of BACK_END_MOVE_ERRORS) {
      expect(errorLabel(code as never)).not.toBe(code);
      expect(errorLabel(code as never).length).toBeGreaterThan(20);
    }
  });

  it('has a text for every refusal central answers with, chosen by its closed code, and says why a redelivery failed', () => {
    expect(Object.keys(MOVE_REFUSALS).sort()).toEqual([...BACK_END_MOVE_REFUSALS].sort());
    for (const code of BACK_END_MOVE_REFUSALS) expect(moveRefusalText({ error: code })).toBe(MOVE_REFUSALS[code]);
    // the text of a retiring target is its own, not the one of a draining target
    expect(moveRefusalText({ error: 'target_cell_retiring' })).toContain('retired');
    expect(moveRefusalText({ error: 'target_cell_retiring' })).not.toContain('drained');
    expect(moveRefusalText({ error: 'cell_settings_differ', settings: ['otp'] })).toContain('differ in');
    expect(moveRefusalText({ error: 'redelivery_failed', reason: 'cell_timeout' })).toContain(errorLabel('cell_timeout'));
    expect(moveRefusalText({ error: 'a_new_code' })).toBeUndefined();
    expect(moveRefusalText('text')).toBeUndefined();
  });

  it('says how many users a cell cannot move and why, once for each reason', () => {
    expect(moveBlockersText(undefined)).toBe('');
    expect(moveBlockersText({ users: 0, first: [] })).toBe('');
    expect(moveBlockersText({ users: 1, first: [{ userId: 'u', error: 'arrive_blocked' }] })).toBe(`1 user cannot be moved: ${errorLabel('arrive_blocked')}`);
    const text = moveBlockersText({ users: 3, first: [{ userId: 'a', error: 'export_too_large' }, { userId: 'b', error: 'export_too_large' }, { userId: 'c', error: 'target_has_user' }] });
    expect(text.startsWith('3 users cannot be moved: ')).toBe(true);
    expect(text.split(errorLabel('export_too_large')).length).toBe(2);
    expect(text).toContain(errorLabel('target_has_user'));
  });

  it('calls a move parked when it is flipped and the new cell keeps refusing it', () => {
    expect(moveParked({ ...move('flipped'), error: 'keep_failed' })).toBe(true);
    expect(moveParked({ ...move('flipped'), error: 'flip_failed' })).toBe(false);
    expect(moveParked({ ...move('arrived'), error: 'keep_failed' })).toBe(false);
  });
});
