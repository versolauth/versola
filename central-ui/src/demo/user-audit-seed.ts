import type { UserAuditMock } from './mock-backend';

/**
 * The Activity screen of the demo console: a week of events of the users a visitor is likely to open. The summary is
 * counted from the events, so the cards, the filters and the list always agree. Addresses are documentation ones
 * (RFC 5737).
 */
type Raw = Record<string, unknown> & { kind: string; outcome: string; severity: string; at: string; minutes: number };
type Fields = Record<string, unknown> & { kind: string; outcome?: string; severity?: string };
/** Where a request came from: the client, the address, the browser or app. */
type Origin = { clientId: string; ip: string; country?: string; userAgent: string };

const HOUR = 60;
const DAY = 24 * HOUR;

const safariMac = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15';
const chromeWindows = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36';
const firefoxLinux = 'Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0';
const firefoxWindows = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0';
const appIphone = 'AcmeMobile/3.4.0 (iPhone; iOS 18.1)';
const appAndroid = 'AcmeMobile/3.4.0 (Android 15; Pixel 8)';

const event = (minutes: number, origin: Origin | null, fields: Fields): Raw => ({
  tenantId: 'acme-retail',
  source: 'auth',
  outcome: 'success',
  severity: 'info',
  actorType: 'user',
  details: {},
  ...origin,
  ...fields,
  minutes,
  at: new Date(Date.now() - minutes * 60_000).toISOString(),
});

/** A sign-in of one browser or app: the finished sign-in, then the token it was exchanged for a second later. */
const signIn = (minutes: number, origin: Origin, amr: string[], scope: string[]): Raw[] => {
  const sessionId = `s_${origin.clientId}_${minutes}`;
  const traceId = `5d1c${String(minutes).padStart(28, '0')}`;
  return [
    event(minutes - 1 / 60, origin, { kind: 'token.issued', sessionId, traceId, details: { grant: 'authorization_code', scope, binding: 'dpop', idToken: true } }),
    event(minutes, origin, { kind: 'login.completed', sessionId, traceId, details: { kind: 'login', amr, priorSession: false } }),
  ];
};

const refresh = (minutes: number, origin: Origin): Raw =>
  event(minutes, origin, { kind: 'token.issued', details: { grant: 'refresh_token', scope: ['openid', 'offline_access'], binding: 'dpop', idToken: false } });

const wrongStep = (minutes: number, origin: Origin, step: 'otp' | 'password', reason: string): Raw =>
  event(minutes, origin, { kind: 'login.step', outcome: 'failure', severity: 'notice', reason, details: { step, kind: 'login' } });

const byAdmin = (minutes: number, kind: string, changed: string[] = []): Raw =>
  event(minutes, { clientId: 'admin-console', ip: '192.0.2.10', userAgent: chromeWindows }, {
    kind, source: 'central', severity: 'notice', actorType: 'admin', actorId: 'dvolkov', targetType: 'user', details: changed.length ? { changed } : {},
  });

/** Distinct values of one field over the events that carry it, with when each was seen and how often. */
function seen(events: Raw[], field: 'ip' | 'userAgent' | 'country') {
  const values = [...new Set(events.map(item => item[field]).filter((value): value is string => typeof value === 'string'))];
  return values.map(value => {
    const own = events.filter(item => item[field] === value);
    return {
      [field]: value,
      firstSeen: own[own.length - 1].at,
      lastSeen: own[0].at,
      count: own.length,
      ...(field === 'ip' && own[0].country ? { country: own[0].country } : {}),
    };
  }).sort((a, b) => b.count - a.count);
}

function report(user: number, raw: Raw[]): UserAuditMock {
  const events = raw.sort((a, b) => a.minutes - b.minutes);
  // Newest first, so the ids fall with the position, as UUIDv7 ids do with age.
  events.forEach((item, index) => { item.id = `0193c2e4-0000-7000-800${user}-${String(1000 - index).padStart(12, '0')}`; });
  const own = events.filter(item => item.source === 'auth');
  const admin = events.filter(item => item.source === 'central');
  const counted = (kind: string, outcome: string) => own.filter(item => item.kind === kind && item.outcome === outcome).length;
  const pairs = [...new Set(own.map(item => `${item.kind}|${item.outcome}`))].map(pair => pair.split('|'));
  const clients = [...new Set(own.map(item => item.clientId).filter((id): id is string => typeof id === 'string'))];
  const shown = (item: Raw): Record<string, unknown> => Object.fromEntries(Object.entries(item).filter(([name]) => name !== 'minutes'));
  return {
    events: events.map(shown),
    summary: {
      byKind: pairs.map(([kind, outcome]) => ({ kind, outcome, count: counted(kind, outcome) })),
      byClient: clients.map(clientId => ({
        clientId,
        logins: own.filter(item => item.clientId === clientId && item.kind === 'login.completed' && item.outcome === 'success').length,
        tokens: own.filter(item => item.clientId === clientId && item.kind === 'token.issued').length,
      })),
      ips: seen(own, 'ip'),
      userAgents: seen(own, 'userAgent'),
      countries: seen(own, 'country'),
      sessions: { created: counted('login.completed', 'success'), ended: counted('session.ended', 'success') },
      factors: own.filter(item => /^account\.(passkey|password)_/.test(item.kind)).map(({ kind, at }) => ({ kind, at })),
      high: own.filter(item => item.severity === 'high').map(shown),
      adminActions: admin.map(item => ({
        at: item.at, actorId: item.actorId, kind: item.kind, changed: (item.details as { changed?: string[] }).changed ?? [],
      })),
    },
  };
}

const id = (user: number) => `00000000-0000-0000-0000-00000000000${user}`;
const customerScope = ['openid', 'profile', 'orders', 'offline_access'];
const staffScope = ['openid', 'profile', 'email'];

export function userAudit(): Record<string, UserAuditMock> {
  const web: Origin = { clientId: 'storefront-web', ip: '198.51.100.7', country: 'KZ', userAgent: safariMac };
  const phone: Origin = { clientId: 'acme-mobile', ip: '198.51.100.23', country: 'KZ', userAgent: appIphone };
  // Somebody else with a stolen refresh token: refused, the token family revoked, and support steps in.
  const stranger: Origin = { clientId: 'acme-mobile', ip: '203.0.113.44', country: 'NL', userAgent: firefoxWindows };
  const support: Origin = { clientId: 'backoffice', ip: '192.0.2.21', country: 'KZ', userAgent: chromeWindows };
  const finance: Origin = { clientId: 'backoffice', ip: '192.0.2.34', country: 'KZ', userAgent: firefoxLinux };
  const android: Origin = { clientId: 'acme-mobile', ip: '198.51.100.61', country: 'KZ', userAgent: appAndroid };
  const reuseTrace = '4bf92f3577b34da6a3ce929d0e0e4736';

  return {
    [id(1)]: report(1, [
      ...signIn(12, web, ['swk', 'user'], customerScope),
      refresh(95, phone),
      ...signIn(190, phone, ['swk', 'user'], customerScope),
      event(DAY + 2 * HOUR, web, { kind: 'session.ended', details: { cause: 'rp_logout', clients: 1 } }),
      byAdmin(DAY + 5 * HOUR, 'admin.user-password.action:reset'),
      event(DAY + 5 * HOUR + 8, stranger, {
        kind: 'token.reuse_detected', outcome: 'denied', severity: 'high', traceId: reuseTrace, details: { tokenType: 'refresh_token' },
      }),
      event(DAY + 5 * HOUR + 9, stranger, {
        kind: 'token.refused', outcome: 'failure', severity: 'notice', reason: 'invalid_grant', traceId: reuseTrace,
        details: { grant: 'refresh_token', detail: 'refresh_token_reused' },
      }),
      wrongStep(DAY + 5 * HOUR + 14, stranger, 'otp', 'wrong_code'),
      wrongStep(DAY + 5 * HOUR + 15, stranger, 'otp', 'wrong_code'),
      refresh(2 * DAY + 40, phone),
      event(3 * DAY + 20, web, { kind: 'account.passkey_enrolled', severity: 'notice', details: { deviceType: 'multiDevice' } }),
      ...signIn(3 * DAY + 24, web, ['pwd', 'otp', 'mfa'], customerScope),
      event(4 * DAY + 3 * HOUR, phone, { kind: 'consent.granted', details: { scope: ['orders', 'offline_access'] } }),
      ...signIn(4 * DAY + 3 * HOUR + 1, phone, ['pwd', 'otp', 'mfa'], customerScope),
      event(5 * DAY + 7 * HOUR, web, { kind: 'account.claims_updated', severity: 'notice' }),
    ]),
    [id(2)]: report(2, [
      ...signIn(45, support, ['pwd', 'otp', 'mfa'], staffScope),
      wrongStep(46, support, 'password', 'invalid_password'),
      event(DAY - 3 * HOUR, support, { kind: 'session.ended', details: { cause: 'rp_logout', clients: 1 } }),
      ...signIn(DAY + 4 * HOUR, support, ['pwd', 'otp', 'mfa'], staffScope),
      event(3 * DAY + 50, support, { kind: 'account.password_changed', severity: 'notice' }),
      ...signIn(3 * DAY + 55, support, ['pwd', 'otp', 'mfa'], staffScope),
    ]),
    [id(3)]: report(3, [
      ...signIn(5, finance, ['hwk', 'user'], staffScope),
      byAdmin(DAY + 90, 'admin.user-roles.update', ['roles']),
      ...signIn(DAY + 2 * HOUR, finance, ['hwk', 'user'], staffScope),
      event(4 * DAY, finance, { kind: 'account.passkey_removed', severity: 'notice' }),
    ]),
    [id(6)]: report(6, [
      ...signIn(20, android, ['pwd', 'otp', 'mfa'], customerScope),
      wrongStep(22, android, 'otp', 'wrong_code'),
      refresh(DAY + 30, android),
      ...signIn(5 * DAY + 2 * HOUR, android, ['pwd', 'otp', 'mfa'], customerScope),
    ]),
  };
}
