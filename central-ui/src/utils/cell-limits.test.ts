import { describe, expect, it } from 'vitest';
import { byPrefixText, draftOf, effectiveLimits, limitsOf, smsText, velocityText, type CellLimits, type CellSettings } from './cell-limits';

const settings: CellSettings = {
  ip: { perMinute: 0, perTenMinutes: 0, perHour: 30, perDay: 0, weight: 20 },
  asn: { perMinute: 0, perTenMinutes: 0, perHour: 0, perDay: 0, weight: 20 },
  prefix: { perMinute: 0, perTenMinutes: 0, perHour: 100, perDay: 0, weight: 30 },
  smsLimits: { default: { sentPerHour: 200, minVolume: 50, minConversion: 0.1 }, byPrefix: { '4915': { sentPerHour: 40, minVolume: 0, minConversion: 0.1 } } },
};

describe('effectiveLimits', () => {
  it('is the settings where the cell has no override', () => {
    expect(effectiveLimits(settings, null)).toEqual(settings);
  });
  it('puts each overridden member in whole and leaves the others', () => {
    const override: CellLimits = { ip: { perMinute: 0, perTenMinutes: 0, perHour: 9, perDay: 0, weight: 5 } };
    const effective = effectiveLimits(settings, override);
    expect(effective.ip).toEqual(override.ip);
    expect(effective.prefix).toEqual(settings.prefix);
    expect(effective.smsLimits).toEqual(settings.smsLimits);
  });
  it('replaces the sms limits whole, the prefixes with them', () => {
    const sms = { default: { sentPerHour: 0, minVolume: 0, minConversion: 0.1 }, byPrefix: {} };
    expect(effectiveLimits(settings, { smsLimits: sms }).smsLimits).toEqual(sms);
  });
});

describe('draftOf and limitsOf', () => {
  it('starts every member off, with the settings values, for a cell with no override', () => {
    const draft = draftOf(settings, null);
    expect([draft.ip.on, draft.asn.on, draft.prefix.on, draft.sms.on]).toEqual([false, false, false, false]);
    expect(draft.ip.perHour).toBe('30');
    expect(limitsOf(draft).errors.none).toBeDefined();
  });
  it('round-trips an override, and only the members that are on are sent', () => {
    const override: CellLimits = { prefix: { perMinute: 0, perTenMinutes: 0, perHour: 7, perDay: 0, weight: 30 }, smsLimits: settings.smsLimits };
    const { limits, errors } = limitsOf(draftOf(settings, override));
    expect(errors).toEqual({});
    expect(limits).toEqual(override);
    expect(Object.keys(limits)).toEqual(['prefix', 'smsLimits']);
  });
  it('refuses what auth refuses: negative or fractional counts, a count past the bound, a weight past the bound', () => {
    const draft = draftOf(settings, null);
    draft.ip = { ...draft.ip, on: true, perHour: '-1' };
    draft.asn = { ...draft.asn, on: true, perDay: '1.5' };
    draft.prefix = { ...draft.prefix, on: true, weight: '100001' };
    const { errors } = limitsOf(draft);
    expect(errors.ip).toContain('per hour');
    expect(errors.asn).toContain('whole number');
    expect(errors.prefix).toContain('weight');
    draft.ip = { ...draft.ip, perHour: '100000001' };
    expect(limitsOf(draft).errors.ip).toContain('between 0 and 100000000');
  });
  it('accepts a negative weight in range', () => {
    const draft = draftOf(settings, null);
    draft.ip = { ...draft.ip, on: true, weight: '-40' };
    expect(limitsOf(draft).limits.ip?.weight).toBe(-40);
  });
  it('refuses SMS counts between 1 and 19, accepts 0 and 20, and a conversion outside 0..1', () => {
    const draft = draftOf(settings, null);
    draft.sms = { ...draft.sms, on: true, sentPerHour: '19' };
    expect(limitsOf(draft).errors.sms).toContain('at least 20');
    draft.sms = { ...draft.sms, sentPerHour: '0', minVolume: '20' };
    expect(limitsOf(draft).errors.sms).toBeUndefined();
    draft.sms = { ...draft.sms, minConversion: '1.2' };
    expect(limitsOf(draft).errors.sms).toContain('0 to 1');
    draft.sms = { ...draft.sms, minConversion: '' };
    expect(limitsOf(draft).errors.sms).toContain('0 to 1');
  });
  it('reads the prefixes a line each, and refuses a prefix that is not 1 to 15 digits, one given twice, and a line that is short', () => {
    const draft = draftOf(settings, { smsLimits: settings.smsLimits });
    draft.sms.byPrefix = '7701 100 0 0.2\n49 0 30 0.3';
    expect(limitsOf(draft).limits.smsLimits?.byPrefix).toEqual({ '7701': { sentPerHour: 100, minVolume: 0, minConversion: 0.2 }, '49': { sentPerHour: 0, minVolume: 30, minConversion: 0.3 } });
    draft.sms.byPrefix = '+77 100 0 0.2';
    expect(limitsOf(draft).errors.sms).toContain('1 to 15 digits');
    draft.sms.byPrefix = '1234567890123456 100 0 0.2';
    expect(limitsOf(draft).errors.sms).toContain('1 to 15 digits');
    draft.sms.byPrefix = '77 100 0 0.2\n77 100 0 0.2';
    expect(limitsOf(draft).errors.sms).toContain('twice');
    draft.sms.byPrefix = '77 100';
    expect(limitsOf(draft).errors.sms).toContain('separated by spaces');
    draft.sms.byPrefix = '77 10 0 0.2';
    expect(limitsOf(draft).errors.sms).toContain('at least 20');
  });
  it('refuses more than 500 prefixes', () => {
    const draft = draftOf(settings, { smsLimits: settings.smsLimits });
    draft.sms.byPrefix = Array.from({ length: 501 }, (_, i) => `${1000 + i} 100 0 0.1`).join('\n');
    expect(limitsOf(draft).errors.sms).toContain('At most 500');
  });
});

describe('text', () => {
  it('says the windows that have a limit and the weight', () => {
    expect(velocityText(settings.ip)).toBe('30 per hour · weight 20');
    expect(velocityText(settings.asn)).toBe('No limit · weight 20');
  });
  it('says the sms limit, and the prefixes in the order a line each', () => {
    expect(smsText(settings.smsLimits.default)).toBe('200 codes per hour, closes below 10% verified from 50 codes');
    expect(smsText({ sentPerHour: 0, minVolume: 0, minConversion: 0.1 })).toBe('No limit');
    expect(byPrefixText({ '49': { sentPerHour: 0, minVolume: 30, minConversion: 0.3 }, '15': { sentPerHour: 20, minVolume: 0, minConversion: 0.1 } })).toBe('15 20 0 0.1\n49 0 30 0.3');
  });
});
