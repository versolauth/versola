/** The limits that belong to one cell, and what an operator types for an override of them. A limit is counted in the cell, so the value in the
 *  antifraud settings is what each cell applies; a cell may have its own for the velocity limits by address (`ip`, `asn`, `prefix`) and for
 *  the SMS limits (`PUT /antifraud/settings/cells`). The bounds are auth's (`AntifraudTuningStore.invalid`), checked here only so that an
 *  operator hears of a mistake in the field; central says the last word. */

export type VelocityLimit = { perMinute: number; perTenMinutes: number; perHour: number; perDay: number; weight: number };
export type SmsLimit = { sentPerHour: number; minVolume: number; minConversion: number };
export type SmsLimits = { default: SmsLimit; byPrefix: Record<string, SmsLimit> };

/** The settings, as far as a cell's limits are concerned. */
export type AddressLimits = { ip: VelocityLimit; asn: VelocityLimit; prefix: VelocityLimit };
export type CellSettings = AddressLimits & { smsLimits: SmsLimits };

/** The override of one cell: a member that is absent is the settings'. */
export type CellLimits = { ip?: VelocityLimit; asn?: VelocityLimit; prefix?: VelocityLimit; smsLimits?: SmsLimits };

export const VELOCITY_KEYS = ['ip', 'asn', 'prefix'] as const;
export type VelocityKey = typeof VELOCITY_KEYS[number];

export const MAX_COUNT = 100_000_000;
export const MAX_WEIGHT = 100_000;
export const MIN_SMS_COUNT = 20;
export const MAX_PREFIXES = 500;

export const VELOCITY_FIELDS = [
  { id: 'perMinute', label: 'Per minute' },
  { id: 'perTenMinutes', label: 'Per 10 minutes' },
  { id: 'perHour', label: 'Per hour' },
  { id: 'perDay', label: 'Per day' },
  { id: 'weight', label: 'Weight' },
] as const;

export const SMS_FIELDS = [
  { id: 'sentPerHour', label: 'Codes per hour' },
  { id: 'minVolume', label: 'Minimum volume' },
  { id: 'minConversion', label: 'Minimum conversion' },
] as const;

/** The settings a cell applies: the stored ones with the override put in. */
export function effectiveLimits(settings: CellSettings, override: CellLimits | null): CellSettings {
  return {
    ip: override?.ip ?? settings.ip,
    asn: override?.asn ?? settings.asn,
    prefix: override?.prefix ?? settings.prefix,
    smsLimits: override?.smsLimits ?? settings.smsLimits,
  };
}

/** What a velocity limit says, in a line: the windows that have a limit (0 is none), and its weight. */
export function velocityText(limit: VelocityLimit): string {
  const windows = [['minute', limit.perMinute], ['10 minutes', limit.perTenMinutes], ['hour', limit.perHour], ['day', limit.perDay]] as const;
  const set = windows.filter(([, count]) => count > 0).map(([name, count]) => `${count} per ${name}`);
  return `${set.length ? set.join(', ') : 'No limit'} · weight ${limit.weight}`;
}

/** What an SMS limit says, in a line; 0 is off. */
export function smsText(limit: SmsLimit): string {
  const parts: string[] = [];
  if (limit.sentPerHour > 0) parts.push(`${limit.sentPerHour} codes per hour`);
  if (limit.minVolume > 0) parts.push(`closes below ${limit.minConversion * 100}% verified from ${limit.minVolume} codes`);
  return parts.length ? parts.join(', ') : 'No limit';
}

/** The text of the draft: every field is what the operator typed. */
export type VelocityDraft = { on: boolean; perMinute: string; perTenMinutes: string; perHour: string; perDay: string; weight: string };
export type SmsDraft = { on: boolean; sentPerHour: string; minVolume: string; minConversion: string; byPrefix: string };
export type LimitsDraft = { ip: VelocityDraft; asn: VelocityDraft; prefix: VelocityDraft; sms: SmsDraft };

const velocityDraft = (on: boolean, limit: VelocityLimit): VelocityDraft => ({
  on, perMinute: String(limit.perMinute), perTenMinutes: String(limit.perTenMinutes), perHour: String(limit.perHour), perDay: String(limit.perDay), weight: String(limit.weight),
});

/** One line per prefix: `4915 200 50 0.1` (prefix, codes per hour, minimum volume, minimum conversion). */
export function byPrefixText(byPrefix: Record<string, SmsLimit>): string {
  return Object.entries(byPrefix).sort(([a], [b]) => a.localeCompare(b))
    .map(([prefix, limit]) => `${prefix} ${limit.sentPerHour} ${limit.minVolume} ${limit.minConversion}`).join('\n');
}

/** The editor starts from what the cell applies now: a member that is overridden is on, one that is not shows the settings' value, off. */
export function draftOf(settings: CellSettings, override: CellLimits | null): LimitsDraft {
  const sms = override?.smsLimits ?? settings.smsLimits;
  return {
    ip: velocityDraft(!!override?.ip, override?.ip ?? settings.ip),
    asn: velocityDraft(!!override?.asn, override?.asn ?? settings.asn),
    prefix: velocityDraft(!!override?.prefix, override?.prefix ?? settings.prefix),
    sms: {
      on: !!override?.smsLimits,
      sentPerHour: String(sms.default.sentPerHour), minVolume: String(sms.default.minVolume), minConversion: String(sms.default.minConversion),
      byPrefix: byPrefixText(sms.byPrefix),
    },
  };
}

const WHOLE = /^-?\d+$/;

function whole(text: string, min: number, max: number, what: string): { value: number } | { error: string } {
  const trimmed = text.trim();
  if (!WHOLE.test(trimmed) || !Number.isSafeInteger(Number(trimmed))) return { error: `${what}: a whole number.` };
  const value = Number(trimmed);
  return value < min || value > max ? { error: `${what}: between ${min} and ${max}.` } : { value };
}

function smsCount(text: string, what: string): { value: number } | { error: string } {
  const found = whole(text, 0, MAX_COUNT, what);
  if ('error' in found) return found;
  return found.value !== 0 && found.value < MIN_SMS_COUNT ? { error: `${what}: 0 (off) or at least ${MIN_SMS_COUNT}.` } : found;
}

function conversion(text: string, what: string): { value: number } | { error: string } {
  const trimmed = text.trim();
  const value = Number(trimmed);
  return trimmed === '' || Number.isNaN(value) || value < 0 || value > 1 ? { error: `${what}: a number from 0 to 1.` } : { value };
}

export type DraftErrors = Partial<Record<VelocityKey | 'sms' | 'none', string>>;

function velocityOf(draft: VelocityDraft, name: string): { value: VelocityLimit } | { error: string } {
  const counts = (['perMinute', 'perTenMinutes', 'perHour', 'perDay'] as const).map(id => [id, whole(draft[id], 0, MAX_COUNT, `${VELOCITY_FIELDS.find(f => f.id === id)!.label}`)] as const);
  const weight = whole(draft.weight, -MAX_WEIGHT, MAX_WEIGHT, 'Weight');
  const failed = [...counts.map(([, found]) => found), weight].find(found => 'error' in found);
  if (failed && 'error' in failed) return { error: `${name} ${failed.error.charAt(0).toLowerCase()}${failed.error.slice(1)}` };
  const value = (found: { value: number } | { error: string }) => (found as { value: number }).value;
  return { value: { perMinute: value(counts[0][1]), perTenMinutes: value(counts[1][1]), perHour: value(counts[2][1]), perDay: value(counts[3][1]), weight: value(weight) } };
}

function smsOf(draft: SmsDraft): { value: SmsLimits } | { error: string } {
  const sent = smsCount(draft.sentPerHour, 'Codes per hour');
  const volume = smsCount(draft.minVolume, 'Minimum volume');
  const rate = conversion(draft.minConversion, 'Minimum conversion');
  const failed = [sent, volume, rate].find(found => 'error' in found);
  if (failed && 'error' in failed) return { error: failed.error };
  const byPrefix: Record<string, SmsLimit> = {};
  const lines = draft.byPrefix.split('\n').map(line => line.trim()).filter(line => line !== '');
  if (lines.length > MAX_PREFIXES) return { error: `At most ${MAX_PREFIXES} prefixes.` };
  for (const line of lines) {
    const [prefix, perHour, volumeText, rateText, ...rest] = line.split(/\s+/);
    if (rest.length || rateText === undefined) return { error: `"${line}": a prefix, codes per hour, minimum volume and minimum conversion, separated by spaces.` };
    if (!/^\d{1,15}$/.test(prefix)) return { error: `"${prefix}": a prefix is 1 to 15 digits.` };
    if (prefix in byPrefix) return { error: `"${prefix}" is given twice.` };
    const own = [smsCount(perHour, `${prefix}, codes per hour`), smsCount(volumeText, `${prefix}, minimum volume`), conversion(rateText, `${prefix}, minimum conversion`)];
    const bad = own.find(found => 'error' in found);
    if (bad && 'error' in bad) return { error: bad.error };
    byPrefix[prefix] = { sentPerHour: (own[0] as { value: number }).value, minVolume: (own[1] as { value: number }).value, minConversion: (own[2] as { value: number }).value };
  }
  return { value: { default: { sentPerHour: (sent as { value: number }).value, minVolume: (volume as { value: number }).value, minConversion: (rate as { value: number }).value }, byPrefix } };
}

/** The override the draft says, or what is wrong with it, by member. An override that overrides nothing is not one. */
export function limitsOf(draft: LimitsDraft): { limits: CellLimits; errors: DraftErrors } {
  const limits: CellLimits = {};
  const errors: DraftErrors = {};
  for (const key of VELOCITY_KEYS) {
    if (!draft[key].on) continue;
    const found = velocityOf(draft[key], key === 'ip' ? 'Address' : key === 'asn' ? 'AS' : 'Range');
    if ('error' in found) errors[key] = found.error;
    else limits[key] = found.value;
  }
  if (draft.sms.on) {
    const found = smsOf(draft.sms);
    if ('error' in found) errors.sms = found.error;
    else limits.smsLimits = found.value;
  }
  if (Object.keys(limits).length === 0 && Object.keys(errors).length === 0) errors.none = 'Override at least one of the limits, or reset the cell to the default.';
  return { limits, errors };
}
