import { describe, expect, it } from 'vitest';
import { describeEvent, parseUserAuditReport, summaryCards } from '../utils/user-audit';
import { demoSeed } from './seed';

describe('the activity of the demo users', () => {
  const entries = Object.entries(demoSeed.userAudit ?? {});

  it('belongs to users of the demo and names clients it has', () => {
    const users = new Set((demoSeed.users ?? []).map(user => user.id));
    const clients = new Set([...Object.values(demoSeed.clients ?? {}).flat().map(client => client.id), 'admin-console']);
    expect(entries.length).toBeGreaterThan(0);
    for (const [id, audit] of entries) {
      expect(users).toContain(id);
      for (const event of audit.events) expect(clients).toContain(event.clientId);
    }
  });

  it('is read by the console, newest first, every event with a title of its own', () => {
    for (const [userId, audit] of entries) {
      const window = { from: audit.events[0].at, to: audit.events[0].at, retentionFrom: audit.events[0].at };
      const report = parseUserAuditReport({ userId, window, events: audit.events, summary: audit.summary });
      expect(report.events.map(event => event.at)).toEqual(report.events.map(event => event.at).sort().reverse());
      expect(new Set(report.events.map(event => event.id)).size).toBe(report.events.length);
      for (const event of report.events) expect(describeEvent(event).title).not.toBe(event.kind);
      const failed = summaryCards(report.summary, report.events, false, at => at).find(card => card.id === 'failed');
      expect(failed?.value).toBe(report.events.filter(event => event.kind.startsWith('login.') && event.outcome !== 'success').length);
    }
  });
});
