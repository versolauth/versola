import { describe, expect, it } from 'vitest';
import { NO_HANDOFF_KEY_TEXT, handoffKeyText, replaceKeyDialog } from './handoff-key';

const time = (at: string) => `<${at}>`;

describe('handoffKeyText', () => {
  it('says since when the key is in use, and nothing more when no replacement waits', () => {
    expect(handoffKeyText({ keyId: 'a1', since: '2026-12-01T10:00:00Z' }, time)).toEqual({ since: 'In use since <2026-12-01T10:00:00Z>', next: null });
  });

  it('says when a published replacement takes over', () => {
    expect(handoffKeyText({ keyId: 'a1', since: '2026-12-01T10:00:00Z', next: '2026-12-31T10:00:00Z' }, time))
      .toEqual({ since: 'In use since <2026-12-01T10:00:00Z>', next: 'Replaced automatically at <2026-12-31T10:00:00Z>' });
  });

  it('is nothing for a cell with no key', () => {
    expect(handoffKeyText(undefined, time)).toBeNull();
    expect(handoffKeyText(null, time)).toBeNull();
  });

  it('says for a missing key what it costs', () => {
    expect(NO_HANDOFF_KEY_TEXT).toContain('cannot be signed');
  });
});

describe('replaceKeyDialog', () => {
  it('says that the new key signs now, the previous one stops at once, a sign-in of the last minute fails, and when to use it', () => {
    const dialog = replaceKeyDialog(true);
    expect(dialog.confirmLabel).toBe('Replace key');
    expect(dialog.messageSuffix).toContain('gets a new key now');
    expect(dialog.messageSuffix).toContain('stops being accepted at once');
    expect(dialog.messageSuffix).toContain('in the last minute fails');
    expect(dialog.messageSuffix).toContain('may have leaked');
    expect(dialog.messageSuffix).toContain('every 30 days');
  });

  it('for a cell with no key creates the first one and promises no loss', () => {
    const dialog = replaceKeyDialog(false);
    expect(dialog.confirmLabel).toBe('Create key');
    expect(dialog.messageSuffix).not.toContain('stops being accepted');
  });
});
