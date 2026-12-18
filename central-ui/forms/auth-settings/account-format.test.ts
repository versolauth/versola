import { describe, expect, it } from 'vitest';
import { deviceName, formatDay, plural, uniqueName } from './account-format';

describe('formatDay', () => {
  it('writes the day in words, in the language asked for', () => {
    expect(formatDay('2026-12-08T09:33:00Z', 'en-GB')).toBe('8 December 2026');
    expect(formatDay('2026-12-08T09:33:00Z', 'ru')).toMatch(/^8 декабря 2026/);
  });

  it('adds the minute when asked', () => {
    expect(formatDay('2026-12-08T09:33:00Z', 'en-GB', true)).toMatch(/^8 December 2026 at \d{2}:33$/);
  });

  it('returns what it was given when that is not a date', () => {
    expect(formatDay('soon', 'en')).toBe('soon');
  });

  it('still formats for a locale code the browser does not know', () => {
    expect(formatDay('2026-12-08T09:33:00Z', 'not a locale')).not.toBe('');
  });
});

describe('plural', () => {
  const ru = { n_one: '{count} активная', n_few: '{count} активные', n_many: '{count} активных', n_other: '{count} активной' };
  const en = { n_one: '{count} active', n_other: '{count} active sessions' };

  it('picks the Russian form by the count', () => {
    expect([1, 2, 5, 11, 21, 22].map(count => plural(ru, 'n', count, 'ru'))).toEqual([
      '1 активная', '2 активные', '5 активных', '11 активных', '21 активная', '22 активные',
    ]);
  });

  it('uses the general form where the language has no such category, or the strings lack it', () => {
    expect(plural(en, 'n', 1, 'en')).toBe('1 active');
    expect(plural(en, 'n', 3, 'en')).toBe('3 active sessions');
    expect(plural(en, 'n', 3, 'ru')).toBe('3 active sessions');
    expect(plural(en, 'n', 3, 'not a locale')).toBe('3 active sessions');
  });
});

describe('deviceName', () => {
  it('names the common devices', () => {
    expect(deviceName('Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15')).toBe('iPhone');
    expect(deviceName('Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36')).toBe('Android');
    expect(deviceName('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36')).toBe('Windows');
    expect(deviceName('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15')).toBe('Mac');
    expect(deviceName('Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36')).toBe('Chromebook');
    expect(deviceName('Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0')).toBe('Linux');
  });

  it('tells an iPad that asks for desktop sites from a Mac by its touch screen', () => {
    const desktopSafari = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15';
    expect(deviceName(desktopSafari, 5)).toBe('iPad');
    expect(deviceName('Mozilla/5.0 (iPad; CPU OS 18_0 like Mac OS X)')).toBe('iPad');
  });

  it('has no name for a user agent it does not recognise', () => {
    expect(deviceName('curl/8.0')).toBeNull();
    expect(deviceName('')).toBeNull();
  });
});

describe('uniqueName', () => {
  it('keeps a name nobody has', () => {
    expect(uniqueName('iPhone', ['Mac', undefined])).toBe('iPhone');
  });

  it('numbers a name that is taken, whatever its case', () => {
    expect(uniqueName('iPhone', ['iphone'])).toBe('iPhone 2');
    expect(uniqueName('iPhone', ['iPhone', ' iPhone 2 ', 'iPhone 3'])).toBe('iPhone 4');
  });
});
