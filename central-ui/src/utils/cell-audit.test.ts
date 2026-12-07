import { describe, expect, it } from 'vitest';
import { auditHistoryWarning, auditRefusalText, auditUsersText, holdsAuditHistory } from './cell-audit';

const time = (at: string) => `<${at}>`;

describe('holdsAuditHistory', () => {
  it('is true for a cell users moved out of inside the retention, and false for one nobody left or that central did not say', () => {
    expect(holdsAuditHistory({ auditHistory: { users: 3, more: false, keptUntil: '2026-11-08T10:00:00Z' } })).toBe(true);
    expect(holdsAuditHistory({ auditHistory: null })).toBe(false);
    expect(holdsAuditHistory({})).toBe(false);
    expect(holdsAuditHistory({ auditHistory: { users: 0, more: false, keptUntil: '2026-11-08T10:00:00Z' } })).toBe(false);
  });
});

describe('auditHistoryWarning', () => {
  it('says how many users and until when the history would have been kept, and what the confirmation is', () => {
    const warning = auditHistoryWarning({ users: 3, more: false, keptUntil: '2026-11-08T10:00:00Z' }, time);
    expect(warning.text).toContain('3 users');
    expect(warning.text).toContain('<2026-11-08T10:00:00Z>');
    expect(warning.acknowledgement).toBe('Delete the audit history of 3 users with the cell');
  });

  it('writes one user in the singular', () => {
    const warning = auditHistoryWarning({ users: 1, more: false, keptUntil: '2026-11-08T10:00:00Z' }, time);
    expect(warning.text).toContain('of 1 user before');
    expect(warning.acknowledgement).toBe('Delete the audit history of 1 user with the cell');
  });
});

describe('a history central read no further than its cap of', () => {
  const capped = { users: 10000, more: true, keptUntil: '2026-11-08T10:00:00Z' };

  it('is told as "more than 10,000 users" in the warning, the box and the refusal, and as the number when it is exact', () => {
    const warning = auditHistoryWarning(capped, time);
    expect(warning.text).toContain('of more than 10,000 users before');
    expect(warning.acknowledgement).toBe('Delete the audit history of more than 10,000 users with the cell');
    expect(auditRefusalText({ error: 'cell_holds_audit', users: 10000, more: true, keptUntil: capped.keptUntil }, time)).toContain('more than 10,000 users would be lost');
    expect(auditRefusalText({ error: 'cell_holds_audit', users: 10000, more: false, keptUntil: capped.keptUntil }, time)).toContain('10000 users would be lost');
    expect(auditUsersText(10000, true)).toBe('more than 10,000 users');
    expect(auditUsersText(1, false)).toBe('1 user');
  });
});

describe('auditRefusalText', () => {
  it('reads central\'s refusal and names the numbers', () => {
    const text = auditRefusalText({ error: 'cell_holds_audit', users: 2, keptUntil: '2026-11-08T10:00:00Z' }, time);
    expect(text).toContain('2 users');
    expect(text).toContain('<2026-11-08T10:00:00Z>');
  });

  it('is nothing for another refusal or no body', () => {
    expect(auditRefusalText({ error: 'cell_settings_differ' }, time)).toBeUndefined();
    expect(auditRefusalText(undefined, time)).toBeUndefined();
    expect(auditRefusalText('text', time)).toBeUndefined();
  });

  it('still refuses without numbers when central sent none', () => {
    expect(auditRefusalText({ error: 'cell_holds_audit' }, time)).toContain('not confirmed');
  });
});
