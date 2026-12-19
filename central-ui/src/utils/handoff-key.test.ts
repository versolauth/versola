import { describe, expect, it } from 'vitest';
import { KEY_PROPAGATION_TEXT, MAKE_KEY_HINT, NO_HANDOFF_KEY_TEXT, REPLACE_KEY_HINT, handoffKeyText, keyReplacedText, replaceKeyDialog } from './handoff-key';

const time = (at: string) => `<${at}>`;

describe('handoffKeyText', () => {
  it('says since when the key is in use, and nothing more when no replacement waits', () => {
    expect(handoffKeyText({ keyId: 'a1', since: '2026-12-01T10:00:00Z' }, time)).toEqual({ since: 'In use since <2026-12-01T10:00:00Z>', next: null });
  });

  it('says when a published replacement takes over', () => {
    expect(handoffKeyText({ keyId: 'a1', since: '2026-12-01T10:00:00Z', next: '2026-12-31T10:00:00Z' }, time))
      .toEqual({ since: 'In use since <2026-12-01T10:00:00Z>', next: 'Replaced automatically at <2026-12-31T10:00:00Z>' });
  });

  it('gives no time of its own for a key central has not yet been read for', () => {
    const text = handoffKeyText({ keyId: 'a1' }, time);
    expect(text?.since).toContain('shown when this page next reads central');
    expect(text?.since).not.toContain('<');
  });

  it('is nothing for a cell with no key', () => {
    expect(handoffKeyText(undefined, time)).toBeNull();
    expect(handoffKeyText(null, time)).toBeNull();
  });

  it('says for a missing key what it costs', () => {
    expect(NO_HANDOFF_KEY_TEXT).toContain('cannot sign a sign-in it hands over to another cell');
    expect(NO_HANDOFF_KEY_TEXT).not.toContain('Create');
  });
});

describe('replaceKeyDialog', () => {
  const dialog = replaceKeyDialog();

  it('says what central does, how long it takes to reach every cell, what it costs meanwhile, and when to use it', () => {
    expect(dialog.confirmLabel).toBe('Replace key');
    expect(dialog.messageSuffix).toContain('Central makes a new key and deletes the previous one now');
    expect(dialog.messageSuffix).toContain('Every cell has the change within about 15 seconds');
    expect(dialog.messageSuffix).toContain('15 seconds unless it was changed');
    expect(dialog.messageSuffix).toContain('a sign-in handed over from this cell can fail');
    expect(dialog.messageSuffix).toContain('may have leaked');
  });

  it('promises nothing "at once" or "from now", and hard-codes no schedule', () => {
    for (const text of [dialog.messageSuffix, keyReplacedText('kz-1'), REPLACE_KEY_HINT, MAKE_KEY_HINT]) {
      expect(text).not.toMatch(/at once|from now|\d+ days/);
    }
    expect(dialog.messageSuffix).toContain('on a schedule');
  });

  it('names the same time everywhere', () => {
    expect(KEY_PROPAGATION_TEXT).toBe('about 15 seconds');
    expect(keyReplacedText('kz-1')).toContain(`within ${KEY_PROPAGATION_TEXT}`);
    expect(REPLACE_KEY_HINT).toContain(`within ${KEY_PROPAGATION_TEXT}`);
  });
});
