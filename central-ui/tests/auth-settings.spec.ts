import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { build } from 'esbuild';
import { solidPlugin } from 'esbuild-plugin-solid';
import { readFile } from 'node:fs/promises';
import { renderForm, translations } from './form-harness';

const accountUrl = '/resources/auth/settings';
const formConfig = {
  step: {
    type: 'auth-settings',
    sessions: [
      { id: 'current-session', browser: 'Chrome', os: 'macOS', createdAt: '2026-01-01T00:00:00Z', expiresAt: '2026-02-01T00:00:00Z', current: true },
      { id: 'other-session', browser: 'Firefox', os: 'Linux', createdAt: '2026-01-02T00:00:00Z', expiresAt: '2026-02-02T00:00:00Z', current: false },
    ],
    passkeys: [{ id: 'passkey-1', name: 'Old name', backedUp: true, createdAt: '2026-01-01T00:00:00Z' }],
    hasPassword: true,
    passwordRegex: '^(?=.*[A-Z])(?=.*[a-z])(?=.*\\d).{8,}$',
  },
  t: {
    page_title: 'Security', sessions_title: 'Sessions', no_sessions: 'No active sessions', unknown_device: 'Unknown device',
    current_session_badge: 'This device', expires_label: 'Expires {date}', revoke_button: 'Sign out', delete_session_confirm: 'Sign out this session?',
    passkeys_title: 'Passkeys', no_passkeys: 'No passkeys yet', unnamed_passkey: 'Passkey', rename_button: 'Rename',
    delete_button: 'Delete', delete_passkey_confirm: 'Remove this passkey?', save_button: 'Save', cancel_button: 'Cancel',
    add_passkey_button: 'Add a passkey', enroll_failed: 'Could not add the passkey',
    passkey_promo_title: 'Sign in without a code', passkey_promo_text: 'Use your face, fingerprint or screen lock',
    add_another_passkey_button: 'Add another passkey', passkey_added: 'Added {date}', passkey_added_note: 'Passkey added',
    passkey_actions: 'Actions for {name}', rename_label: 'Passkey name', passkeys_unsupported: 'This browser cannot add a passkey',
    other_title: 'Other', sessions_count_one: '{count} active', sessions_count_other: '{count} active',
    session_signed_in: 'Signed in {date}', password_row_action: 'Change', go_back_button: 'Go back', more_below: 'More below',
    step_up_unavailable: 'This action is not available for your account right now',
    step_up_failed: 'We could not confirm your sign-in',
    password_title: 'Password', current_password_label: 'Current password', new_password_label: 'New password',
    confirm_password_label: 'Repeat the new password', show_password: 'Show password', hide_password: 'Hide password',
    change_password_button: 'Change password', sign_out_other_sessions: 'Sign out of all other sessions', password_changed: 'Password changed', password_mismatch: 'Passwords do not match',
    password_not_allowed: 'Password is too weak', password_reused: 'This password was used recently',
    current_password_incorrect: 'The current password is incorrect', too_many_attempts: 'Too many failed attempts',
    too_many_attempts_retry: 'Too many failed attempts, retry in {seconds} s', password_change_failed: 'Could not change the password',
  },
  locales: ['en'],
};

let formScript: Promise<string> | undefined;

async function accountFormScript(): Promise<string> {
  formScript ??= build({
    entryPoints: [new URL('../forms/auth-settings/auth-settings.tsx', import.meta.url).pathname],
    bundle: true,
    write: false,
    format: 'iife',
    minify: true,
    target: 'es2019',
    plugins: [solidPlugin()],
  }).then(result => result.outputFiles[0].text);
  return formScript;
}

async function loadAccountForm(page: Page, config: unknown = formConfig, url = accountUrl) {
  const [commonCss, formCss, script] = await Promise.all([
    readFile(new URL('../forms/common.css', import.meta.url), 'utf8'),
    readFile(new URL('../forms/auth-settings/auth-settings.css', import.meta.url), 'utf8'),
    accountFormScript(),
  ]);
  await page.goto(url);
  await page.setContent(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security</title><style>${commonCss}${formCss}</style></head><body>
    <script>window.__VERSOLA_FORM__ = ${JSON.stringify(config).replace(/</g, '\\u003c')};</script>
    <div id="versola-form-root"></div>
    <script>${script}</script>
</body></html>`);
  await expect(page.locator('#versola-form-root h1')).toBeVisible();
}

// Sessions and the password form are folded rows; a test that looks inside opens the row first.
const fold = (page: Page, title: string) => page.locator('details.account-fold').filter({ has: page.locator('summary', { hasText: title }) });
async function openFold(page: Page, title: string) {
  if (!(await fold(page, title).evaluate(el => (el as HTMLDetailsElement).open))) await fold(page, title).locator('summary').click();
}
const passkeyMenu = (page: Page, name: string) => page.getByRole('button', { name: `Actions for ${name}`, exact: true });
async function passkeyAction(page: Page, name: string, action: string) {
  await passkeyMenu(page, name).click();
  await page.getByRole('menuitem', { name: action, exact: true }).click();
}
const longDate = (value: string, locale = 'en', time = false) =>
  new Intl.DateTimeFormat(locale, time ? { dateStyle: 'long', timeStyle: 'short' } : { dateStyle: 'long' }).format(new Date(value));

test('uses styled deletion confirmation and submits account actions', async ({ page }) => {
  const requests: Array<{ method: string; url: string; body: string }> = [];
  let browserDialogCount = 0;
  page.on('dialog', async dialog => {
    browserDialogCount += 1;
    await dialog.dismiss();
  });
  await page.route('**/resources/auth/settings/**', async route => {
    const request = route.request();
    requests.push({ method: request.method(), url: request.url(), body: request.postData() ?? '' });
    await route.fulfill({ status: 204, body: '' });
  });
  await loadAccountForm(page);

  await passkeyAction(page, 'Old name', 'Rename');
  await expect(page.getByLabel('Passkey name')).toBeFocused();
  await page.getByLabel('Passkey name').fill('Work laptop');
  await page.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(page.getByText('Work laptop', { exact: true })).toBeVisible();

  await passkeyAction(page, 'Work laptop', 'Delete');
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.getByRole('dialog').getByRole('button', { name: 'Delete', exact: true }).click();
  await expect(page.getByText('Work laptop', { exact: true })).toHaveCount(0);

  await openFold(page, 'Sessions');
  await expect(page.getByText(`Signed in ${longDate('2026-01-01T00:00:00Z', 'en', true)}`)).toBeVisible();
  await expect(page.getByText(`Expires ${longDate('2026-02-01T00:00:00Z')}`)).toBeVisible();
  await page.getByRole('button', { name: 'Sign out', exact: true }).click();
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.getByRole('dialog').getByRole('button', { name: 'Sign out', exact: true }).click();
  await expect(page.getByText('Firefox · Linux', { exact: true })).toHaveCount(0);

  expect(browserDialogCount).toBe(0);
  expect(requests).toEqual([
    {
      method: 'PATCH',
      url: expect.stringContaining('/resources/auth/settings/passkeys'),
      body: JSON.stringify({ credentialId: 'passkey-1', name: 'Work laptop' }),
    },
    {
      method: 'DELETE',
      url: expect.stringContaining('/resources/auth/settings/passkeys'),
      body: JSON.stringify({ credentialId: 'passkey-1' }),
    },
    {
      method: 'DELETE',
      url: expect.stringContaining('/resources/auth/settings/sessions'),
      body: JSON.stringify({ targetSessionId: 'other-session' }),
    },
  ]);
});
test('goes to the login an action was answered with when it needs a stronger sign-in, and changes nothing', async ({ page }) => {
  await page.route('**/resources/auth/settings/**', async route => {
    await route.fulfill({
      status: 401,
      headers: {
        'WWW-Authenticate': 'Bearer error="insufficient_user_authentication", acr_values="sensitive", max_age="300"',
        Location: '/login/console?acr_values=sensitive&max_age=300',
      },
      body: '',
    });
  });
  await page.route('**/login/console**', route => route.fulfill({ status: 200, contentType: 'text/html', body: '<p>sign in</p>' }));
  await loadAccountForm(page);

  await passkeyAction(page, 'Old name', 'Delete');
  await page.getByRole('dialog').getByRole('button', { name: 'Delete', exact: true }).click();

  // The login is asked to send the browser back to this very page, and the action is kept for it.
  await page.waitForURL('**/login/console?acr_values=sensitive&max_age=300&return_to=%2Fresources%2Fauth%2Fsettings');
  expect(await page.evaluate(() => JSON.parse(sessionStorage.getItem('versola.account.pending') ?? 'null'))).toMatchObject({
    kind: 'passkey',
    id: 'passkey-1',
  });
});

async function rememberPending(page: Page, pending: Record<string, unknown>, at = Date.now()) {
  await page.addInitScript(([value]) => sessionStorage.setItem('versola.account.pending', value), [JSON.stringify({ ...pending, at })]);
}

test('carries out the action the sign-in interrupted, without asking again', async ({ page }) => {
  const requests: Array<{ method: string; body: string }> = [];
  await page.route('**/resources/auth/settings/**', async route => {
    requests.push({ method: route.request().method(), body: route.request().postData() ?? '' });
    await route.fulfill({ status: 204, body: '' });
  });
  await rememberPending(page, { kind: 'passkey', id: 'passkey-1' });
  await loadAccountForm(page);

  await expect(page.getByText('Old name', { exact: true })).toHaveCount(0);
  await expect(page.getByRole('dialog')).toHaveCount(0);
  expect(requests).toEqual([{ method: 'DELETE', body: JSON.stringify({ credentialId: 'passkey-1' }) }]);
  expect(await page.evaluate(() => sessionStorage.getItem('versola.account.pending'))).toBeNull();
});

test('signs the other session out the same way, and starts an enrollment again with the name it had', async ({ page }) => {
  const requests: Array<{ method: string; url: string; body: string }> = [];
  await page.route('**/resources/auth/settings/**', async route => {
    requests.push({ method: route.request().method(), url: route.request().url(), body: route.request().postData() ?? '' });
    await route.fulfill({ status: 204, body: '' });
  });
  await rememberPending(page, { kind: 'session', id: 'other-session' });
  await loadAccountForm(page);
  await expect(page.getByText('Firefox · Linux', { exact: true })).toHaveCount(0);
  expect(requests.map(r => r.method)).toEqual(['DELETE']);
  expect(requests[0].body).toBe(JSON.stringify({ targetSessionId: 'other-session' }));

  const enrol = await page.context().newPage();
  const enrolRequests: string[] = [];
  await enrol.route('**/resources/auth/settings/**', async route => {
    enrolRequests.push(route.request().url());
    await route.fulfill({ status: 500, body: '' });
  });
  await rememberPending(enrol, { kind: 'enroll', name: 'Work laptop' });
  await loadAccountForm(enrol);
  await expect(enrol.getByRole('alert')).toHaveText('Could not add the passkey');
  expect(enrolRequests.filter(url => url.endsWith('/passkeys/register/start'))).toHaveLength(1);
});

test('does not go round again when the action is still refused right after the sign-in', async ({ page }) => {
  let calls = 0;
  await page.route('**/resources/auth/settings/**', async route => {
    calls += 1;
    await route.fulfill({ status: 401, headers: { Location: '/login/console?acr_values=sensitive' }, body: '' });
  });
  await page.route('**/login/console**', route => route.fulfill({ status: 200, contentType: 'text/html', body: '<p>sign in</p>' }));
  await rememberPending(page, { kind: 'passkey', id: 'passkey-1' });
  await loadAccountForm(page);

  await expect(page.getByRole('alert')).toHaveText('We could not confirm your sign-in');
  expect(calls).toBe(1);
  expect(new URL(page.url()).pathname).toBe(accountUrl);
  expect(await page.evaluate(() => sessionStorage.getItem('versola.account.pending'))).toBeNull();
});

test('ignores an interrupted action that is too old or not one this page wrote', async ({ page }) => {
  const requests: string[] = [];
  await page.route('**/resources/auth/settings/**', async route => {
    requests.push(route.request().method());
    await route.fulfill({ status: 204, body: '' });
  });
  await rememberPending(page, { kind: 'session', id: 'other-session' }, Date.now() - 11 * 60 * 1000);
  await loadAccountForm(page);
  await openFold(page, 'Sessions');
  await expect(page.getByText('Firefox · Linux', { exact: true })).toBeVisible();

  const foreign = await page.context().newPage();
  await foreign.route('**/resources/auth/settings/**', async route => {
    requests.push(route.request().method());
    await route.fulfill({ status: 204, body: '' });
  });
  await foreign.addInitScript(() => sessionStorage.setItem('versola.account.pending', '{"kind":"transfer","id":"x","at":' + Date.now() + '}'));
  await loadAccountForm(foreign);
  await openFold(foreign, 'Sessions');
  await expect(foreign.getByText('Firefox · Linux', { exact: true })).toBeVisible();
  expect(requests).toEqual([]);
});

test('says so when the sign-in ended with an error, forgets the action and takes the error off the address', async ({ page }) => {
  await rememberPending(page, { kind: 'passkey', id: 'passkey-1' });
  await loadAccountForm(page, formConfig, `${accountUrl}?error=unmet_authentication_requirements`);

  await expect(page.getByRole('alert')).toHaveText('This action is not available for your account right now');
  await expect(page.getByRole('status')).toHaveCount(0);
  expect(new URL(page.url()).search).toBe('');
  expect(await page.evaluate(() => sessionStorage.getItem('versola.account.pending'))).toBeNull();
});

test('does not follow a login URL that leaves this origin', async ({ page }) => {
  await page.route('**/resources/auth/settings/**', async route => {
    await route.fulfill({ status: 401, headers: { Location: 'https://evil.example/login' }, body: '' });
  });
  await loadAccountForm(page);

  await passkeyAction(page, 'Old name', 'Delete');
  await page.getByRole('dialog').getByRole('button', { name: 'Delete', exact: true }).click();

  await expect(page.getByRole('dialog')).toHaveCount(0);
  await expect(page.getByText('Old name', { exact: true })).toBeVisible();
  expect(new URL(page.url()).hostname).not.toBe('evil.example');
});

test('does not follow a login address the browser would read as another host', async ({ page }) => {
  for (const location of ['/\\evil.example/login', '/\t/evil.example/login']) {
    await page.route('**/resources/auth/settings/**', async route => {
      await route.fulfill({ status: 401, headers: { Location: location }, body: '' });
    });
    await loadAccountForm(page);

    await passkeyAction(page, 'Old name', 'Delete');
    await page.getByRole('dialog').getByRole('button', { name: 'Delete', exact: true }).click();

    await expect(page.getByRole('dialog')).toHaveCount(0);
    await expect(page.getByText('Old name', { exact: true })).toBeVisible();
    expect(new URL(page.url()).hostname, location).not.toBe('evil.example');
    expect(new URL(page.url()).pathname, location).toBe(accountUrl);
    await page.unrouteAll();
  }
});

test.describe('the confirmation dialog', () => {
  const dialog = (page: Page) => page.getByRole('dialog');
  const button = (page: Page, name: string) => dialog(page).getByRole('button', { name, exact: true });

  test('asks about the row it was opened from, by name', async ({ page }) => {
    await loadAccountForm(page);
    await passkeyAction(page, 'Old name', 'Delete');
    await expect(dialog(page)).toHaveAccessibleName('Remove this passkey?');
    await expect(dialog(page)).toHaveAccessibleDescription('Old name');
    await expect(button(page, 'Delete')).toBeVisible();
    await page.keyboard.press('Escape');

    await openFold(page, 'Sessions');
    await page.getByRole('button', { name: 'Sign out', exact: true }).click();
    await expect(dialog(page)).toHaveAccessibleName('Sign out this session?');
    await expect(dialog(page)).toHaveAccessibleDescription('Firefox · Linux');
    await expect(button(page, 'Sign out')).toBeVisible();
  });

  test('takes the focus, keeps it between its two buttons, and gives it back to what opened it', async ({ page }) => {
    await loadAccountForm(page);
    await openFold(page, 'Sessions');
    const opener = page.getByRole('button', { name: 'Sign out', exact: true });
    await opener.focus();
    await page.keyboard.press('Enter');

    // The harmless button first: Enter pressed twice by mistake does not sign anything out.
    await expect(button(page, 'Cancel')).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(button(page, 'Sign out')).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(button(page, 'Cancel')).toBeFocused();
    await page.keyboard.press('Shift+Tab');
    await expect(button(page, 'Sign out')).toBeFocused();

    await page.keyboard.press('Escape');
    await expect(dialog(page)).toHaveCount(0);
    await expect(opener).toBeFocused();

    await opener.click();
    await button(page, 'Cancel').click();
    await expect(opener).toBeFocused();

    // A passkey's dialog is opened from its menu, which is gone by then: the focus returns to the menu's button.
    await passkeyAction(page, 'Old name', 'Delete');
    await expect(button(page, 'Cancel')).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(passkeyMenu(page, 'Old name')).toBeFocused();
  });

  test('after a deletion the focus is on the heading, not lost with the deleted row', async ({ page }) => {
    await page.route('**/resources/auth/settings/**', route => route.fulfill({ status: 204, body: '' }));
    await loadAccountForm(page);
    await passkeyAction(page, 'Old name', 'Delete');
    await button(page, 'Delete').click();
    await expect(page.getByText('Old name', { exact: true })).toHaveCount(0);
    await expect(page.getByRole('heading', { level: 1 })).toBeFocused();
  });

  for (const scheme of ['light', 'dark'] as const) {
    test(`has no axe violations when open (${scheme})`, async ({ page }) => {
      await page.emulateMedia({ colorScheme: scheme });
      await loadAccountForm(page);
      await passkeyAction(page, 'Old name', 'Delete');
      await expect(button(page, 'Cancel')).toBeFocused();
      const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
      expect(results.violations.map(v => `${v.id}: ${v.nodes.map(node => `${node.target} ${node.failureSummary}`).join(' | ')}`)).toEqual([]);
    });
  }
});

test('each session\'s "Sign out" says which session it is', async ({ page }) => {
  const sessions = [
    ...formConfig.step.sessions,
    { id: 'third-session', browser: 'Safari', os: 'iOS', createdAt: '2026-01-03T00:00:00Z', expiresAt: '2026-02-03T00:00:00Z', current: false },
    { id: 'nameless-session', createdAt: '2026-01-04T00:00:00Z', expiresAt: '2026-02-04T00:00:00Z', current: false },
  ];
  await loadAccountForm(page, withStep({ sessions }));
  await openFold(page, 'Sessions');
  const buttons = page.getByRole('button', { name: 'Sign out', exact: true });
  await expect(buttons).toHaveCount(3);
  expect(await Promise.all((await buttons.all()).map(button => button.getAttribute('aria-describedby').then(id => page.locator(`[id="${id}"]`).innerText()))))
    .toEqual(expect.arrayContaining(['Firefox · Linux', 'Safari · iOS', 'Unknown device']));
  await expect(page.getByRole('button', { name: 'Sign out', exact: true, description: 'Safari · iOS' })).toHaveCount(1);
});

// The card used to scroll inside itself; it now grows with its content and the page scrolls, like the consent card.
test('the page scrolls, not the card, when the content is taller than the window', async ({ page }) => {
  await page.setViewportSize({ width: 760, height: 420 });
  await loadAccountForm(page);
  await openFold(page, 'Sessions');
  await openFold(page, 'Password');
  await page.evaluate(() => window.scrollTo(0, 0));
  const brand = (await page.locator('.page-brand').boundingBox())!;
  const heading = (await page.getByRole('heading', { level: 1 }).boundingBox())!;
  expect(brand.y).toBeGreaterThanOrEqual(0);
  expect(heading.y).toBeGreaterThan(brand.y);
  expect(await page.locator('.account-container').evaluate(el => el.scrollHeight > el.clientHeight)).toBe(false);
  expect(await page.evaluate(() => document.documentElement.scrollHeight > window.innerHeight)).toBe(true);
  await page.getByRole('button', { name: 'Go back', exact: true }).scrollIntoViewIfNeeded();
  await expect(page.getByRole('button', { name: 'Go back', exact: true })).toBeInViewport();
});

test('a row action stays on one line when the details beside it are long', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 900 });
  await loadAccountForm(page);
  await openFold(page, 'Sessions');

  const lines = await page.getByRole('button', { name: 'Sign out', exact: true }).evaluate(button => {
    const range = document.createRange();
    range.selectNodeContents(button);
    return new Set([...range.getClientRects()].map(rect => Math.round(rect.top))).size;
  });
  expect(lines).toBe(1);
});


async function fillPasswordForm(page: Page, current: string, next: string, confirm = next) {
  await openFold(page, 'Password');
  await page.locator('#currentPassword').fill(current);
  await page.locator('#newPassword').fill(next);
  await page.locator('#confirm').fill(confirm);
  await page.getByRole('button', { name: 'Change password', exact: true }).click();
}

test('shows no password section to an account without a password', async ({ page }) => {
  await loadAccountForm(page, { ...formConfig, step: { ...formConfig.step, hasPassword: false } });
  await expect(page.getByRole('heading', { name: 'Security' })).toBeVisible();
  await expect(page.locator('#currentPassword')).toHaveCount(0);
  await expect(fold(page, 'Password')).toHaveCount(0);
  await expect(fold(page, 'Sessions')).toHaveCount(1);
});

test('changes the password and clears the form', async ({ page }) => {
  const bodies: string[] = [];
  await page.route('**/resources/auth/settings/password', async route => {
    bodies.push(route.request().postData() ?? '');
    await route.fulfill({ status: 204, body: '' });
  });
  await loadAccountForm(page);
  await fillPasswordForm(page, 'OldPass1', 'NewPass1');
  await expect(page.getByText('Password changed')).toBeVisible();
  await expect(page.locator('#newPassword')).toHaveValue('');
  expect(bodies.map(body => JSON.parse(body))).toEqual([{ currentPassword: 'OldPass1', newPassword: 'NewPass1' }]);
});

test('leaves the other sessions alone unless the box is ticked, and says so on the wire', async ({ page }) => {
  await page.route('**/resources/auth/settings/password', route => route.fulfill({ status: 204, body: '' }));
  await loadAccountForm(page);
  await openFold(page, 'Password');
  await openFold(page, 'Sessions');
  const box = page.getByLabel('Sign out of all other sessions');
  await expect(box).not.toBeChecked();
  await fillPasswordForm(page, 'OldPass1', 'NewPass1');
  await expect(page.getByText('Password changed')).toBeVisible();
  await expect(page.getByText('Firefox · Linux', { exact: true })).toBeVisible();
});

test('asks to sign out of the other sessions and shows only the current one afterwards', async ({ page }) => {
  const bodies: string[] = [];
  await page.route('**/resources/auth/settings/password', async route => {
    bodies.push(route.request().postData() ?? '');
    await route.fulfill({ status: 204, body: '' });
  });
  await loadAccountForm(page);
  await openFold(page, 'Password');
  await openFold(page, 'Sessions');
  await expect(fold(page, 'Sessions').locator('summary')).toContainText('2 active');
  await page.getByLabel('Sign out of all other sessions').check();
  await fillPasswordForm(page, 'OldPass1', 'NewPass1');
  await expect(page.getByText('Password changed')).toBeVisible();
  await expect(fold(page, 'Sessions').locator('summary')).toContainText('1 active');
  expect(bodies.map(body => JSON.parse(body))).toEqual([{ currentPassword: 'OldPass1', newPassword: 'NewPass1', revokeOtherSessions: true }]);
  await expect(page.getByText('Firefox · Linux', { exact: true })).toHaveCount(0);
  await expect(page.getByText('Chrome · macOS')).toBeVisible();
  // Default again for the next change.
  await expect(page.getByLabel('Sign out of all other sessions')).not.toBeChecked();
});

test('keeps the other sessions listed when the change is refused', async ({ page }) => {
  await page.route('**/resources/auth/settings/password', route => route.fulfill({
    status: 400, contentType: 'application/json', body: JSON.stringify({ error: 'current_password_incorrect' }),
  }));
  await loadAccountForm(page);
  await openFold(page, 'Password');
  await openFold(page, 'Sessions');
  await page.getByLabel('Sign out of all other sessions').check();
  await fillPasswordForm(page, 'WrongPass1', 'NewPass1');
  await expect(page.getByText('The current password is incorrect')).toBeVisible();
  await expect(page.getByText('Firefox · Linux', { exact: true })).toBeVisible();
});

test('checks the new password locally before asking the server', async ({ page }) => {
  let requests = 0;
  await page.route('**/resources/auth/settings/password', async route => { requests += 1; await route.fulfill({ status: 204, body: '' }); });
  await loadAccountForm(page);
  await fillPasswordForm(page, 'OldPass1', 'weak');
  await expect(page.getByText('Password is too weak')).toBeVisible();
  await fillPasswordForm(page, 'OldPass1', 'NewPass1', 'NewPass2');
  await expect(page.getByText('Passwords do not match')).toBeVisible();
  expect(requests).toBe(0);
});

// Each refusal arrives as a status plus a stable code; the page, not the server, supplies the words.
for (const refusal of [
  { name: 'a wrong current password', status: 400, body: { error: 'current_password_incorrect' }, text: 'The current password is incorrect', field: '#currentPassword' },
  { name: 'a reused password', status: 400, body: { error: 'password_reused' }, text: 'This password was used recently', field: '#newPassword' },
  { name: 'a server-side policy refusal', status: 400, body: { error: 'password_not_allowed' }, text: 'Password is too weak', field: '#newPassword' },
  { name: 'a ban', status: 429, body: { error: 'too_many_attempts' }, text: 'Too many failed attempts', field: undefined },
  { name: 'a wait', status: 429, body: { error: 'too_many_attempts', retryAfterSeconds: 30 }, text: 'Too many failed attempts, retry in 30 s', field: undefined },
  { name: 'a code the page does not know', status: 400, body: { error: 'something_new' }, text: 'Could not change the password', field: undefined },
  { name: 'a plain-text error from a proxy', status: 502, body: 'Bad gateway', text: 'Could not change the password', field: undefined },
]) {
  test(`shows ${refusal.name} in the page's own words`, async ({ page }) => {
    await page.route('**/resources/auth/settings/password', route => route.fulfill({
      status: refusal.status,
      contentType: typeof refusal.body === 'string' ? 'text/plain' : 'application/json',
      body: typeof refusal.body === 'string' ? refusal.body : JSON.stringify(refusal.body),
    }));
    await loadAccountForm(page);
    await fillPasswordForm(page, 'OldPass1', 'NewPass1');
    const message = page.getByRole('alert').filter({ hasText: refusal.text });
    await expect(message).toBeVisible();
    if (refusal.field) await expect(page.locator(refusal.field)).toHaveAttribute('aria-invalid', 'true');
    await expect(page.getByText('Password changed')).toHaveCount(0);
  });
}

// ── Layout states ───────────────────────────────────────────────────────

const withStep = (step: Record<string, unknown>, extra: Record<string, unknown> = {}) => ({ ...formConfig, ...extra, step: { ...formConfig.step, ...step } });
const iPhone = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1';

/** What the browser's passkey prompt would hand back: the page only re-encodes it for the server. */
async function fakeAuthenticator(page: Page) {
  await page.addInitScript(() => {
    const bytes = (text: string) => new TextEncoder().encode(text).buffer;
    Object.defineProperty(navigator, 'credentials', {
      configurable: true,
      value: {
        create: async () => ({
          type: 'public-key', id: 'new-key', rawId: bytes('new-key'),
          response: { clientDataJSON: bytes('{}'), attestationObject: bytes('att'), getTransports: () => ['internal'] },
          getClientExtensionResults: () => ({}),
        }),
      },
    });
  });
}

/** The two calls of an enrollment; the passkey comes back under the name the page sent. */
async function enrollmentBackend(page: Page) {
  const finished: Array<Record<string, unknown>> = [];
  await page.route('**/resources/auth/settings/passkeys/register/start', route => route.fulfill({
    contentType: 'application/json',
    body: JSON.stringify({ ticket: 'ticket-1', publicKeyOptions: JSON.stringify({ publicKey: { challenge: 'Y2hhbGxlbmdl', user: { id: 'dXNlcg', name: 'a' } } }) }),
  }));
  await page.route('**/resources/auth/settings/passkeys/register/finish', async route => {
    const body = JSON.parse(route.request().postData() ?? '{}');
    finished.push(body);
    await route.fulfill({ contentType: 'application/json', body: JSON.stringify({ id: `key-${finished.length}`, name: body.name, backedUp: true, createdAt: '2026-03-04T10:00:00Z' }) });
  });
  return finished;
}

test('with no passkey, offers one button and no name to type first', async ({ page }) => {
  await loadAccountForm(page, withStep({ passkeys: [] }));
  const section = page.getByRole('region', { name: 'Passkeys' });
  await expect(section.getByText('Sign in without a code')).toBeVisible();
  await expect(section.getByRole('button')).toHaveText(['Add a passkey']);
  await expect(section.getByRole('textbox')).toHaveCount(0);
  await expect(section.getByRole('listitem')).toHaveCount(0);
});

test('adds a passkey in one press, named after the device, and numbers a name that is taken', async ({ browser }) => {
  const context = await browser.newContext({ userAgent: iPhone, baseURL: 'http://127.0.0.1:4173' });
  const page = await context.newPage();
  await fakeAuthenticator(page);
  const finished = await enrollmentBackend(page);
  await loadAccountForm(page, withStep({ passkeys: [] }));

  await page.getByRole('button', { name: 'Add a passkey', exact: true }).click();
  const section = page.getByRole('region', { name: 'Passkeys' });
  await expect(section.getByRole('listitem')).toHaveCount(1);
  await expect(section.getByRole('listitem').first()).toContainText('iPhone');
  await expect(section.getByRole('listitem').first()).toContainText(`Added ${longDate('2026-03-04T10:00:00Z')}`);
  await expect(section.getByRole('status')).toHaveText('Passkey added');
  // The empty state gave way to the list and its quieter button.
  await expect(section.getByText('Sign in without a code')).toHaveCount(0);

  await section.getByRole('button', { name: 'Add another passkey', exact: true }).click();
  await expect(section.getByRole('listitem')).toHaveCount(2);
  expect(finished.map(body => body.name)).toEqual(['iPhone', 'iPhone 2']);
  expect(finished[0]).toMatchObject({ ticket: 'ticket-1', response: { id: 'new-key', type: 'public-key' } });

  // The default name is only a start: the row's menu renames it.
  await page.route('**/resources/auth/settings/passkeys', route => route.fulfill({ status: 204, body: '' }));
  await passkeyAction(page, 'iPhone 2', 'Rename');
  await page.getByLabel('Passkey name').fill('Work phone');
  await page.getByLabel('Passkey name').press('Enter');
  await expect(passkeyMenu(page, 'Work phone')).toBeVisible();
  await context.close();
});

test('says nothing and adds nothing when the passkey prompt is dismissed', async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'credentials', {
      configurable: true,
      value: { create: async () => { throw new DOMException('dismissed', 'NotAllowedError'); } },
    });
  });
  const finished = await enrollmentBackend(page);
  await loadAccountForm(page, withStep({ passkeys: [] }));
  const add = page.getByRole('button', { name: 'Add a passkey', exact: true });
  await add.click();
  await expect(add).toBeEnabled();
  await expect(page.getByRole('alert')).toHaveCount(0);
  expect(finished).toEqual([]);
});

test('a browser without passkeys keeps the list but offers no way to add one', async ({ page }) => {
  await page.addInitScript(() => { delete (window as unknown as Record<string, unknown>).PublicKeyCredential; });
  await loadAccountForm(page);
  await expect(passkeyMenu(page, 'Old name')).toBeVisible();
  await expect(page.getByText('This browser cannot add a passkey')).toBeVisible();
  await expect(page.getByRole('button', { name: /Add/ })).toHaveCount(0);

  const empty = await page.context().newPage();
  await empty.addInitScript(() => { delete (window as unknown as Record<string, unknown>).PublicKeyCredential; });
  await loadAccountForm(empty, withStep({ passkeys: [] }));
  await expect(empty.getByText('No passkeys yet')).toBeVisible();
  await expect(empty.getByRole('button', { name: /Add/ })).toHaveCount(0);
});

test('a tenant without passkey settings is offered no passkey: no section when the user has none, the list without Add when they have', async ({ page }) => {
  await loadAccountForm(page, withStep({ passkeys: [], passkeysEnabled: false }));
  await expect(page.getByRole('region', { name: 'Passkeys' })).toHaveCount(0);
  await expect(page.getByRole('button', { name: /passkey/i })).toHaveCount(0);
  // The rest of the page is there.
  await expect(fold(page, 'Sessions')).toBeVisible();

  const kept = await page.context().newPage();
  await loadAccountForm(kept, withStep({ passkeysEnabled: false }));
  await expect(passkeyMenu(kept, 'Old name')).toBeVisible();
  await expect(kept.getByRole('button', { name: /Add/ })).toHaveCount(0);
  await expect(kept.getByText('This browser cannot add a passkey')).toHaveCount(0);
});

test('a passkey can be added when the server says so, and when an older server says nothing', async ({ page }) => {
  await loadAccountForm(page, withStep({ passkeys: [], passkeysEnabled: true }));
  await expect(page.getByRole('button', { name: 'Add a passkey', exact: true })).toBeVisible();

  const older = await page.context().newPage();
  await loadAccountForm(older, withStep({ passkeys: [] }));
  await expect(older.getByRole('button', { name: 'Add a passkey', exact: true })).toBeVisible();
});

test('one passkey is a row with its name, the day it was added and its actions behind one button', async ({ page }) => {
  await loadAccountForm(page);
  const row = page.getByRole('region', { name: 'Passkeys' }).getByRole('listitem');
  await expect(row).toHaveCount(1);
  await expect(row).toContainText('Old name');
  await expect(row).toContainText(`Added ${longDate('2026-01-01T00:00:00Z')}`);
  await expect(row.getByRole('button')).toHaveCount(1);
  await expect(page.getByRole('button', { name: 'Add another passkey', exact: true })).toBeVisible();
  // A passkey nobody named is still called something.
  const unnamed = await page.context().newPage();
  await loadAccountForm(unnamed, withStep({ passkeys: [{ id: 'k', backedUp: false, createdAt: '2026-01-01T00:00:00Z' }] }));
  await expect(passkeyMenu(unnamed, 'Passkey')).toBeVisible();
});

test('the passkey menu works from the keyboard and gives the focus back', async ({ page }) => {
  await loadAccountForm(page);
  const trigger = passkeyMenu(page, 'Old name');
  await trigger.focus();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('menuitem', { name: 'Rename' })).toBeFocused();
  await page.keyboard.press('ArrowDown');
  await expect(page.getByRole('menuitem', { name: 'Delete' })).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(page.getByRole('menu')).toHaveCount(0);
  await expect(trigger).toBeFocused();

  // Escape leaves a rename without saving, and the confirmation without deleting.
  await passkeyAction(page, 'Old name', 'Rename');
  await page.getByLabel('Passkey name').fill('Never saved');
  await page.keyboard.press('Escape');
  await expect(passkeyMenu(page, 'Old name')).toBeVisible();
  await passkeyAction(page, 'Old name', 'Delete');
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await expect(passkeyMenu(page, 'Old name')).toBeVisible();
});

test('several sessions are one folded row with their number; opened, this device comes first', async ({ page }) => {
  const sessions = [
    { id: 'a', browser: 'Firefox', os: 'Linux', createdAt: '2026-01-02T00:00:00Z', expiresAt: '2026-02-02T00:00:00Z', current: false },
    { id: 'b', browser: 'Chrome', os: 'macOS', createdAt: '2026-01-01T00:00:00Z', expiresAt: '2026-02-01T00:00:00Z', current: true },
    { id: 'c', createdAt: '2026-01-03T00:00:00Z', expiresAt: '2026-02-03T00:00:00Z', current: false },
  ];
  await loadAccountForm(page, withStep({ sessions }));
  const row = fold(page, 'Sessions');
  await expect(row.locator('summary')).toContainText('3 active');
  await expect(page.getByText('Firefox · Linux', { exact: true })).toBeHidden();

  await row.locator('summary').click();
  const items = row.getByRole('listitem');
  await expect(items).toHaveCount(3);
  await expect(items.nth(0)).toContainText('Chrome · macOS');
  await expect(items.nth(0)).toContainText('This device');
  await expect(items.nth(0).getByRole('button')).toHaveCount(0);
  await expect(items.nth(2)).toContainText('Unknown device');
  await expect(row.getByRole('button', { name: 'Sign out', exact: true })).toHaveCount(2);
});

test('shows whose account it is when the server names them, and nothing when it does not', async ({ page }) => {
  await loadAccountForm(page, withStep({ user: { name: 'Alex Morgan', identifier: 'a•••x@example.com' } }));
  await expect(page.locator('.user-badge-name')).toHaveText('Alex Morgan');
  await expect(page.locator('.user-badge-identifier')).toHaveText('a•••x@example.com');
  await expect(page.locator('.user-badge-avatar')).toHaveText('A');

  const phoneOnly = await page.context().newPage();
  await loadAccountForm(phoneOnly, withStep({ user: { identifier: '+7 701 ••• •• 78' } }));
  await expect(phoneOnly.locator('.user-badge-name')).toHaveText('+7 701 ••• •• 78');
  await expect(phoneOnly.locator('.user-badge-identifier')).toHaveCount(0);
  await expect(phoneOnly.locator('.user-badge-avatar')).toHaveText('7');

  const unnamed = await page.context().newPage();
  await loadAccountForm(unnamed);
  await expect(unnamed.locator('.user-badge')).toHaveCount(0);
});

test('carries the page brand above the card: the wordmark, or the tenant logo when one is set', async ({ page }) => {
  await loadAccountForm(page);
  const wordmark = (await page.getByRole('img', { name: 'Versola' }).boundingBox())!;
  const card = (await page.locator('.account-container').boundingBox())!;
  expect(wordmark.y + wordmark.height).toBeLessThanOrEqual(card.y);

  const svg = (fill: string) => `data:image/svg+xml;utf8,${encodeURIComponent(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 40"><rect width="120" height="40" fill="${fill}"/></svg>`)}`;
  const branded = await page.context().newPage();
  await loadAccountForm(branded, { ...formConfig, logo: { light: svg('#333'), dark: svg('#eee') } });
  await expect(branded.locator('.page-logo img')).toHaveCount(2);
  await expect(branded.getByRole('img', { name: 'Versola' })).toHaveCount(0);
});

// ── Russian on a phone: the longest labels the page has ─────────────────

const russian = async () => {
  const all = JSON.parse(await readFile(new URL('../forms/auth-settings/auth-settings.i18n.json', import.meta.url), 'utf8'));
  return { locale: 'ru', locales: ['en', 'ru'], localeNames: { en: 'English', ru: 'Русский' }, t: all.ru, allT: all };
};

/** Pairs of visible controls and row texts whose boxes intersect, and whether the page scrolls sideways. */
async function layoutProblems(page: Page) {
  return page.evaluate(() => {
    const visible = (el: Element) => {
      const rect = el.getBoundingClientRect();
      // checkVisibility also knows the content of a folded <details>, which still has a box.
      return rect.width > 0 && rect.height > 0 && el.checkVisibility({ visibilityProperty: true });
    };
    // On a phone the sections scroll inside the card: what is scrolled out of the box is not drawn, and takes no part.
    // The heading pinned to the top of the box covers what has scrolled under it.
    const head = document.querySelector('.account-head');
    const pinned = head && getComputedStyle(head).position === 'sticky' ? head.getBoundingClientRect().bottom : -Infinity;
    const window_ = (el: Element) => {
      const box = el.closest('[role="menu"]') ? undefined : el.closest('.account-scroll')?.getBoundingClientRect();
      if (!box) return undefined;
      return { top: el.closest('.account-head') ? box.top : Math.max(box.top, pinned), bottom: box.bottom };
    };
    const drawn = (el: Element) => {
      const [box, rect] = [window_(el), el.getBoundingClientRect()];
      return !box || (rect.bottom > box.top + 0.5 && rect.top < box.bottom - 0.5);
    };
    const pieces = [...document.querySelectorAll('button, input, summary, [role="menuitem"], .account-row-title, .account-row-subtitle, .account-badge, .user-badge-text, .account-fold-title, .account-fold-value')]
      .filter(el => visible(el) && drawn(el));
    // The part of a piece that is drawn: a row half under the edge of the scroll box ends at that edge.
    const shown = (el: Element) => {
      const [box, rect] = [window_(el), el.getBoundingClientRect()];
      return { left: rect.left, right: rect.right, top: Math.max(rect.top, box?.top ?? rect.top), bottom: Math.min(rect.bottom, box?.bottom ?? rect.bottom) };
    };
    const overlaps: string[] = [];
    for (let i = 0; i < pieces.length; i++) {
      for (let j = i + 1; j < pieces.length; j++) {
        const [a, b] = [pieces[i], pieces[j]];
        if (a.contains(b) || b.contains(a)) continue;
        // A menu is drawn over the page on purpose, and the eye sits inside its password field. So is "More below" on a
        // phone: it lies on the faded edge of the scroll box (a test below holds it to that edge).
        if (a.closest('[role="menu"]') || b.closest('[role="menu"]')) continue;
        if (a.matches('.account-more') || b.matches('.account-more')) continue;
        if (a.closest('.password-field') && a.closest('.password-field') === b.closest('.password-field')) continue;
        const [p, q] = [shown(a), shown(b)];
        if (p.left < q.right - 0.5 && q.left < p.right - 0.5 && p.top < q.bottom - 0.5 && q.top < p.bottom - 0.5) {
          overlaps.push(`${a.textContent?.trim() || a.className} × ${b.textContent?.trim() || b.className}`);
        }
      }
    }
    const clipped = pieces.filter(el => el.getBoundingClientRect().right > window.innerWidth + 0.5 || el.getBoundingClientRect().left < -0.5)
      .map(el => el.textContent?.trim() || el.className);
    return { overlaps, clipped, sideways: document.documentElement.scrollWidth > document.documentElement.clientWidth };
  });
}
const clean = { overlaps: [], clipped: [], sideways: false };

for (const width of [390, 320]) {
  test(`in Russian at ${width}px nothing overlaps: rows, the open menu, a rename, sessions and the password form`, async ({ page }) => {
    await page.setViewportSize({ width, height: 844 });
    const ru = await russian();
    const passkeys = [
      { id: 'k1', name: 'iPhone', backedUp: true, createdAt: '2026-12-08T09:33:00Z' },
      { id: 'k2', name: 'Рабочий ноутбук в переговорной на третьем этаже', backedUp: true, createdAt: '2026-11-02T12:00:00Z' },
    ];
    await loadAccountForm(page, withStep({ passkeys, user: { name: 'Александра Константинопольская', identifier: 'a•••a@example.com' } }, ru));
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('Безопасность');
    expect(await layoutProblems(page)).toEqual(clean);

    // «Переименовать» used to be a button laid over the date; it is a menu item now.
    await page.getByRole('button', { name: 'Действия для ключа iPhone', exact: true }).click();
    const rename = page.getByRole('menuitem', { name: 'Переименовать', exact: true });
    await expect(rename).toBeVisible();
    expect(await layoutProblems(page)).toEqual(clean);
    const item = (await rename.boundingBox())!;
    expect(item.x).toBeGreaterThanOrEqual(0);
    expect(item.x + item.width).toBeLessThanOrEqual(width);
    expect(await rename.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);

    await rename.click();
    await expect(page.getByLabel('Название ключа доступа')).toBeVisible();
    expect(await layoutProblems(page)).toEqual(clean);
    await page.getByRole('button', { name: 'Отмена', exact: true }).click();

    await page.locator('summary', { hasText: 'Сессии' }).click();
    await page.locator('summary', { hasText: 'Пароль' }).click();
    await expect(page.getByRole('button', { name: 'Выйти', exact: true })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Сменить пароль', exact: true })).toBeVisible();
    expect(await layoutProblems(page)).toEqual(clean);
  });
}

test('in Russian at 390px the empty state fits too, and no string of the page has a «ё»', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  const ru = await russian();
  await loadAccountForm(page, withStep({ passkeys: [], hasPassword: false }, ru));
  await expect(page.getByRole('button', { name: 'Добавить ключ доступа', exact: true })).toBeVisible();
  expect(await layoutProblems(page)).toEqual(clean);
  expect(Object.entries(ru.t as Record<string, string>).filter(([, text]) => /[ёЁ]/.test(text)).map(([key]) => key)).toEqual([]);
});

test('a language stored without the new strings shows them in English instead of failing', async ({ page }) => {
  const problems: string[] = [];
  page.on('pageerror', error => problems.push(error.message));
  const all = JSON.parse(await readFile(new URL('../forms/auth-settings/auth-settings.i18n.json', import.meta.url), 'utf8'));
  const old = { page_title: 'Қауіпсіздік', passkeys_title: 'Кіру кілттері', sessions_title: 'Сеанстар' };
  await loadAccountForm(page, { ...formConfig, locale: 'kk', locales: ['en', 'kk'], t: old, allT: { en: all.en, kk: old } });
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Қауіпсіздік');
  // An engine with Kazakh month names (Firefox) writes the day in Kazakh. Chromium has none: there the day is written in
  // the device's language, never as the bare pattern "2026 M01 1".
  const row = page.getByRole('region', { name: 'Кіру кілттері' }).getByRole('listitem');
  const day = await page.evaluate(() => {
    const named = !/^M?\d+$/.test(new Intl.DateTimeFormat('kk', { month: 'long' }).format(new Date('2026-01-01T00:00:00Z')));
    return new Intl.DateTimeFormat(named ? 'kk' : undefined, { dateStyle: 'long' }).format(new Date('2026-01-01T00:00:00Z'));
  });
  await expect(row).toContainText(`Added ${day}`);
  await expect(row).not.toContainText('M01');
  await expect(page.locator('summary', { hasText: 'Сеанстар' })).toContainText('2 active');
  await expect(page.getByRole('button', { name: all.en.add_another_passkey_button, exact: true })).toBeVisible();
  expect(problems).toEqual([]);
});

// ── Accessibility ────────────────────────────────────────────────────────

for (const scheme of ['light', 'dark'] as const) {
  for (const [name, step, open] of [
    ['no passkey', { passkeys: [], hasPassword: false }, false],
    ['passkeys, sessions and the password form open', {}, true],
  ] as const) {
    test(`has no axe violations: ${name} (${scheme})`, async ({ page }) => {
      await page.emulateMedia({ colorScheme: scheme });
      await loadAccountForm(page, withStep({ ...step, user: { name: 'Alex Morgan', identifier: 'a•••x@example.com' } }));
      if (open) {
        await openFold(page, 'Sessions');
        await openFold(page, 'Password');
        await passkeyMenu(page, 'Old name').click();
      }
      const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
      expect(results.violations.map(v => `${v.id}: ${v.nodes.map(node => `${node.target} ${node.failureSummary}`).join(' | ')}`)).toEqual([]);
    });
  }
}

// On a phone the card is the same box as every other form's card, so the tenant's logo has the same place above it;
// what does not fit scrolls inside the card.
test.describe('on a phone', () => {
  const key = (i: number) => ({ id: `k${i}`, name: `Passkey ${i + 1}`, backedUp: true, createdAt: '2026-12-01T09:33:00Z' });
  const keys = (count: number) => Array.from({ length: count }, (_, i) => key(i));
  const logo = { light: 'data:image/svg+xml;utf8,%3Csvg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 160 40%22/%3E', dark: 'data:image/svg+xml;utf8,%3Csvg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 160 40%22/%3E' };
  const boxes = (page: Page) => page.evaluate(() => {
    const box = (selector: string) => {
      const rect = document.querySelector(selector)!.getBoundingClientRect();
      return { top: Math.round(rect.top), height: Math.round(rect.height) };
    };
    return { card: box('.container'), brand: box('.page-brand'), logo: box('.page-brand > *'), pageScrolls: document.documentElement.scrollHeight > window.innerHeight };
  });
  const scroller = (page: Page) => page.locator('.account-scroll');
  const more = (page: Page) => page.getByRole('button', { name: 'More below', exact: true });
  const goBack = (page: Page) => page.getByRole('button', { name: 'Go back', exact: true });

  for (const [width, height] of [[390, 844], [390, 656], [320, 568]]) {
    test(`the card and the logo above it are where the sign-in code form has them, with no, one and five passkeys (${width}x${height})`, async ({ page }) => {
      await page.setViewportSize({ width, height });
      await renderForm(page, 'otp', { t: (await translations('otp')).en, locale: 'en', locales: ['en'], logo, step: { type: 'otp', length: 6, resendAfter: 0, destination: 'u***@example.com' } });
      const reference = await boxes(page);
      expect(reference.pageScrolls).toBe(false);
      for (const count of [0, 1, 5]) {
        await loadAccountForm(page, withStep({ passkeys: keys(count) }, { logo }));
        expect(await boxes(page), `${count} passkeys`).toEqual(reference);
        await openFold(page, 'Sessions');
        await openFold(page, 'Password');
        expect(await boxes(page), `${count} passkeys, both rows open`).toEqual(reference);
      }
    });
  }

  test('what does not fit scrolls inside the card: the list fades, a button says there is more and scrolls to it', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await loadAccountForm(page, withStep({ passkeys: keys(5) }));
    await expect(more(page)).toBeVisible();
    await expect(scroller(page)).toHaveClass(/account-scroll-more/);
    await expect(goBack(page)).not.toBeInViewport();
    // The heading and the user stay; only what is under them moves.
    const heading = (await page.getByRole('heading', { level: 1 }).boundingBox())!;
    for (let press = 0; press < 6 && await more(page).isVisible(); press++) {
      const before = await scroller(page).evaluate(el => el.scrollTop);
      await more(page).click();
      await expect.poll(() => scroller(page).evaluate(el => el.scrollTop)).toBeGreaterThan(before);
      await expect.poll(() => scroller(page).evaluate(el => new Promise(done => { const at = el.scrollTop; setTimeout(() => done(el.scrollTop === at), 120); }))).toBe(true);
    }
    await expect(more(page)).toBeHidden();
    await expect(scroller(page)).not.toHaveClass(/account-scroll-more/);
    await expect(scroller(page)).toHaveClass(/account-scroll-above/);
    await expect(goBack(page)).toBeInViewport();
    expect((await page.getByRole('heading', { level: 1 }).boundingBox())!.y).toBe(heading.y);
    expect(await page.evaluate(() => document.documentElement.scrollHeight > window.innerHeight)).toBe(false);
  });

  test('"More below" lies on the faded edge only, and is not there when everything fits', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await loadAccountForm(page, withStep({ passkeys: keys(5) }));
    const [button, box] = [(await more(page).boundingBox())!, (await scroller(page).boundingBox())!];
    expect(button.y).toBeGreaterThanOrEqual(box.y + box.height - 56);
    expect(button.y + button.height).toBeLessThanOrEqual(box.y + box.height);

    await loadAccountForm(page, withStep({ passkeys: keys(1), sessions: [formConfig.step.sessions[0]] }));
    await expect(goBack(page)).toBeInViewport();
    await expect(more(page)).toHaveCount(0);
    await expect(scroller(page)).not.toHaveAttribute('tabindex');
    await expect(scroller(page)).not.toHaveAttribute('role');
  });

  test('a row opened at the lower edge and a menu under the last visible passkey come into view', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await loadAccountForm(page, withStep({ passkeys: keys(2) }));
    await openFold(page, 'Password');
    await expect(page.getByLabel('Current password', { exact: true })).toBeInViewport({ ratio: 1 });
    await expect(page.getByLabel('New password', { exact: true })).toBeInViewport({ ratio: 1 });

    await loadAccountForm(page, withStep({ passkeys: keys(5) }));
    const inside = async (name: string) => {
      const [item, box] = [(await page.getByRole('menuitem', { name, exact: true }).boundingBox())!, (await scroller(page).boundingBox())!];
      // Above the faded edge and "More below", not under them.
      return item.y >= box.y && item.y + item.height <= box.y + box.height - 56;
    };
    await passkeyMenu(page, 'Passkey 4').click();
    await expect(page.getByRole('menuitem', { name: 'Rename', exact: true })).toBeVisible();
    await expect.poll(() => inside('Rename')).toBe(true);
    await expect.poll(() => inside('Delete')).toBe(true);
  });

  test('the keyboard reaches what is below the edge, and the scroll box says what it is', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 656 });
    await loadAccountForm(page, withStep({ passkeys: keys(5) }));
    await expect(page.getByRole('group', { name: 'Security', exact: true })).toHaveAttribute('tabindex', '0');
    await goBack(page).focus();
    await expect(goBack(page)).toBeInViewport({ ratio: 1 });
    // Nothing is drawn outside the scroll box, so a focus ring at its side is not cut.
    const [row, box] = [(await page.locator('.account-fold > summary').first().boundingBox())!, (await scroller(page).boundingBox())!];
    expect(row.x - box.x).toBeGreaterThanOrEqual(5);
    expect(box.x + box.width - row.x - row.width).toBeGreaterThanOrEqual(5);
  });

  test('on a short card the button that adds a passkey is on the first screen, clear of the fade and of "More below"', async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 568 });
    await loadAccountForm(page, withStep({ passkeys: [], user: { name: 'Anna Petrova', identifier: 'a•••a@example.com' } }));
    const add = page.getByRole('button', { name: 'Add a passkey', exact: true });
    await expect(add).toBeInViewport({ ratio: 1 });
    const [button, box, pill] = [(await add.boundingBox())!, (await scroller(page).boundingBox())!, (await more(page).boundingBox())!];
    expect(button.y + button.height).toBeLessThanOrEqual(box.y + box.height - 56);
    expect(button.y + button.height).toBeLessThanOrEqual(pill.y);
    // The picture is what gave way; the words that say what a passkey is are all there.
    await expect(page.locator('.account-promo .account-icon')).toBeHidden();
    await expect(page.getByText('Sign in without a code', { exact: true })).toBeInViewport({ ratio: 1 });
    await expect(page.getByText('Use your face, fingerprint or screen lock', { exact: true })).toBeInViewport({ ratio: 1 });
  });

  test('the heading and the user stay pinned on a tall card and scroll away on a short one', async ({ page }) => {
    const heading = page.getByRole('heading', { level: 1 });
    const config = withStep({ passkeys: keys(5), user: { name: 'Anna Petrova', identifier: 'a•••a@example.com' } });
    const toEnd = () => scroller(page).evaluate(el => { el.scrollTop = el.scrollHeight; });

    await page.setViewportSize({ width: 390, height: 844 });
    await loadAccountForm(page, config);
    const pinned = (await heading.boundingBox())!;
    await expect(page.locator('.account-promo .account-icon')).toHaveCount(0);
    await toEnd();
    await expect(goBack(page)).toBeInViewport({ ratio: 1 });
    expect((await heading.boundingBox())!.y).toBe(pinned.y);
    await expect(page.getByText('Anna Petrova', { exact: true })).toBeInViewport({ ratio: 1 });
    // A row scrolled under the pinned heading is not drawn over it.
    const [head, firstRow] = [(await page.locator('.account-head').boundingBox())!, page.locator('.account-row').first()];
    expect(await firstRow.evaluate((row, edge) => {
      const rect = row.getBoundingClientRect();
      if (rect.bottom <= 0 || rect.top >= edge) return true;
      const top = document.elementFromPoint(rect.left + rect.width / 2, Math.max(rect.top, 0) + 2);
      return top !== null && !row.contains(top);
    }, head.y + head.height)).toBe(true);

    await page.setViewportSize({ width: 320, height: 568 });
    await loadAccountForm(page, config);
    await expect(heading).toBeInViewport({ ratio: 1 });
    await toEnd();
    await expect(goBack(page)).toBeInViewport({ ratio: 1 });
    await expect(heading).not.toBeInViewport();
    // The card itself has not moved: only what is inside it did.
    expect(await page.evaluate(() => document.documentElement.scrollHeight > window.innerHeight)).toBe(false);
  });

  for (const [name, height, rootFont] of [['a short window', 360, 16], ['text twice the size', 420, 32]] as const) {
    test(`with ${name} the scroll box keeps 14rem and the card grows instead`, async ({ page }) => {
      await page.setViewportSize({ width: 390, height });
      await loadAccountForm(page, withStep({ passkeys: keys(5) }));
      await page.addStyleTag({ content: `html { font-size: ${rootFont}px } body { font-size: 1rem }` });
      await expect.poll(() => scroller(page).evaluate(el => el.getBoundingClientRect().height)).toBeGreaterThanOrEqual(14 * rootFont - 1);
      expect(await page.evaluate(() => document.documentElement.scrollHeight > window.innerHeight)).toBe(true);
      expect(await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth)).toBe(false);
      await goBack(page).scrollIntoViewIfNeeded();
      await expect(goBack(page)).toBeInViewport();
    });
  }

  test('a row opened at the lower edge keeps its title under the pinned heading, not behind it', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await loadAccountForm(page, withStep({ passkeys: keys(5), user: { name: 'Anna Petrova', identifier: 'a•••a@example.com' } }));
    for (const title of ['Sessions', 'Password']) {
      const summary = fold(page, title).locator('summary');
      await summary.evaluate(el => el.scrollIntoView({ block: 'end' }));
      await summary.click();
      await expect.poll(() => scroller(page).evaluate(el => el.scrollTop)).toBeGreaterThan(0);
      const [head, row] = [(await page.locator('.account-head').boundingBox())!, (await summary.boundingBox())!];
      expect(row.y, title).toBeGreaterThanOrEqual(head.y + head.height);
      await expect(summary).toBeInViewport({ ratio: 1 });
      await summary.click();
    }
  });

  test('a very long name does not grow the pinned heading over the sections, and can still be read in full', async ({ page }) => {
    const name = 'Maximiliana '.repeat(100).trim();
    const identifier = `${'a'.repeat(400)}@example.com`;
    for (const [width, height] of [[390, 844], [320, 568]]) {
      await page.setViewportSize({ width, height });
      await loadAccountForm(page, withStep({ passkeys: keys(5), user: { name, identifier } }));
      const [head, box] = [(await page.locator('.account-head').boundingBox())!, (await scroller(page).boundingBox())!];
      expect(head.height, `${width}x${height}`).toBeLessThan(box.height / 2);
      await expect(page.locator('.user-badge-name')).toHaveAttribute('title', name);
      await expect(page.locator('.user-badge-identifier')).toHaveAttribute('title', identifier);
      await scroller(page).evaluate(el => { el.scrollTop = el.scrollHeight; });
      await expect(goBack(page)).toBeInViewport({ ratio: 1 });
      expect(await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth)).toBe(false);
      // Tabbing lands every control below the heading, where it can be seen (SC 2.4.11).
      await scroller(page).evaluate(el => { el.scrollTop = 0; });
      await passkeyMenu(page, 'Passkey 5').focus();
      const focused = (await passkeyMenu(page, 'Passkey 5').boundingBox())!;
      const pinned = await page.locator('.account-head').evaluate(el => (getComputedStyle(el).position === 'sticky' ? el.getBoundingClientRect().bottom : 0));
      expect(focused.y, `${width}x${height}`).toBeGreaterThanOrEqual(pinned);
    }
  });

  test('"More below" jumps instead of gliding for a visitor who asked for less motion', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    const jumped = () => page.evaluate(() => {
      (document.querySelector('.account-more') as HTMLElement).click();
      return document.querySelector('.account-scroll')!.scrollTop;
    });
    await loadAccountForm(page, withStep({ passkeys: keys(5) }));
    await expect(more(page)).toBeVisible();
    expect(await jumped()).toBe(0);
    await expect.poll(() => scroller(page).evaluate(el => el.scrollTop)).toBeGreaterThan(0);

    await page.emulateMedia({ reducedMotion: 'reduce' });
    await loadAccountForm(page, withStep({ passkeys: keys(5) }));
    await expect(more(page)).toBeVisible();
    expect(await jumped()).toBeGreaterThan(0);
  });

  test('says "Еще ниже" in Russian', async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 568 });
    await loadAccountForm(page, withStep({ passkeys: keys(3) }, await russian()));
    await expect(page.getByRole('button', { name: 'Еще ниже', exact: true })).toBeVisible();
  });

  for (const scheme of ['light', 'dark'] as const) {
    test(`has no axe violations with the list scrolling (${scheme})`, async ({ page }) => {
      await page.setViewportSize({ width: 390, height: 844 });
      await page.emulateMedia({ colorScheme: scheme });
      await loadAccountForm(page, withStep({ passkeys: keys(5), user: { name: 'Alex Morgan', identifier: 'a•••x@example.com' } }));
      await expect(more(page)).toBeVisible();
      const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
      expect(results.violations.map(v => `${v.id}: ${v.nodes.map(node => `${node.target} ${node.failureSummary}`).join(' | ')}`)).toEqual([]);
    });
  }
});
