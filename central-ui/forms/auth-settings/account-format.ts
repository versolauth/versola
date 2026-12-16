// What the Security page works out for itself from what the browser knows: how a date reads, which plural
// a count takes, and what a new passkey is called before the user names it.

/** A day in the visitor's language ("8 December 2026"); with `time`, the minute as well. The raw value when it is no date. */
export function formatDay(value: string, locale: string, time = false): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  try {
    // A browser may accept a language it has no month names for (Chrome and Kazakh) and print the bare pattern,
    // "2026 M01 8"; the device's own language reads better than that.
    const known = /^M?\d+$/.test(new Intl.DateTimeFormat(locale, { month: 'long' }).format(date)) ? undefined : locale;
    return new Intl.DateTimeFormat(known, time ? { dateStyle: 'long', timeStyle: 'short' } : { dateStyle: 'long' }).format(date);
  } catch (_) {
    return date.toLocaleDateString();
  }
}

/**
 * The string for a count, by the language's plural rule: `<key>_one`, `_few`, `_many` or `_other`
 * (Russian has all four, English two). A language without the category it asks for falls back to `_other`.
 */
export function plural(strings: Record<string, string>, key: string, count: number, locale: string): string {
  let category = 'other';
  try {
    category = new Intl.PluralRules(locale).select(count);
  } catch (_) {
    // An unknown locale code: the general form is still a sentence.
  }
  return (strings[`${key}_${category}`] ?? strings[`${key}_other`] ?? '').replace('{count}', String(count));
}

/**
 * What kind of device this browser runs on, as the name a new passkey starts with: the user can tell an
 * "iPhone" from a "Windows" in the list without having typed anything. `null` when the user agent says nothing
 * recognisable; the caller then uses the page's own word for a passkey.
 */
export function deviceName(userAgent: string, touchPoints = 0): string | null {
  if (/iPhone|iPod/.test(userAgent)) return 'iPhone';
  // An iPad asks for desktop sites as a Mac; only the touch screen tells them apart.
  if (/iPad/.test(userAgent) || (/Macintosh/.test(userAgent) && touchPoints > 1)) return 'iPad';
  if (/Android/.test(userAgent)) return 'Android';
  if (/Windows/.test(userAgent)) return 'Windows';
  if (/Macintosh|Mac OS X/.test(userAgent)) return 'Mac';
  if (/CrOS/.test(userAgent)) return 'Chromebook';
  if (/Linux/.test(userAgent)) return 'Linux';
  return null;
}

/** `name`, or `name 2`, `name 3`, ... when the user already has a passkey called that. */
export function uniqueName(name: string, taken: Array<string | undefined>): string {
  const used = new Set(taken.filter((value): value is string => !!value).map(value => value.trim().toLocaleLowerCase()));
  if (!used.has(name.toLocaleLowerCase())) return name;
  for (let n = 2; ; n++) {
    const candidate = `${name} ${n}`;
    if (!used.has(candidate.toLocaleLowerCase())) return candidate;
  }
}
