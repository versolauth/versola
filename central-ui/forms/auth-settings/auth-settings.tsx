import { render } from 'solid-js/web';
import { createMemo, createSignal, For, onCleanup, onMount, Show } from 'solid-js';
import { getRegistrationResponse, isPasskeyCancellation, passkeysSupported } from '../passkey/webauthn';
import { PageBrand } from '../shared/brand';
import { LocaleSelector, createTranslations } from '../shared/locale';
import { ActionMenu } from '../shared/menu';
import { scrollBehavior } from '../shared/motion';
import { PasswordInput } from '../shared/password-input';
import { UserBadge, type BadgeUser } from '../shared/user-badge';
import type { BaseFormConfig } from '../shared/config';
import { deviceName, formatDay, plural, uniqueName } from './account-format';

type AccountSession = {
  id: string;
  platform?: string;
  os?: string;
  browser?: string;
  version?: string;
  createdAt: string;
  expiresAt: string;
  current: boolean;
};

type AccountPasskey = {
  id: string;
  name?: string;
  backedUp: boolean;
  lastUsedAt?: string;
  createdAt: string;
};

type DeletionRequest =
  | { kind: 'session'; session: AccountSession }
  | { kind: 'passkey'; id: string };

type AccountSettingsStep = {
  type: 'auth-settings';
  /** Whose account this is, when the server can name them: their name and their masked email or phone. */
  user?: BadgeUser;
  sessions: AccountSession[];
  passkeys: AccountPasskey[];
  /** Whether the tenant has passkey settings, so one can be added. A server that predates the field sends none: taken as yes, as before. */
  passkeysEnabled?: boolean;
  hasPassword: boolean;
  passwordRegex: string;
};

interface FormConfig extends BaseFormConfig {
  step: AccountSettingsStep;
  error?: string;
}

declare global {
  interface Window {
    __VERSOLA_FORM__?: FormConfig;
  }
}

// The page is reached through the edge proxy at `/resources/{resourceId}/settings`.
// Edge authenticates the EDGE_SESSION cookie and forwards the caller context upstream,
// so a same-origin fetch() below needs no token handling of its own - only the trailing
// path has to line up with the routes `AccountSettingsController` registers under `/settings`.
function apiBase(): string {
  const path = window.location.pathname;
  return path.endsWith('/') ? path : `${path}/`;
}

// What the user was doing when a step-up took them away, kept for the sign-in's return: sessionStorage,
// so it is this tab's and ends with it, and only for as long as a sign-in takes.
type PendingAction =
  | { kind: 'session'; id: string }
  | { kind: 'passkey'; id: string }
  | { kind: 'enroll'; name: string };

const pendingKey = 'versola.account.pending';
const pendingMaxAgeMs = 10 * 60 * 1000;

function savePending(action: PendingAction) {
  try {
    sessionStorage.setItem(pendingKey, JSON.stringify({ ...action, at: Date.now() }));
  } catch (_) {
    // Storage is unavailable: the sign-in still happens, the user repeats the action.
  }
}

function clearPending() {
  try {
    sessionStorage.removeItem(pendingKey);
  } catch (_) {
    // Nothing to clear.
  }
}

function readPending(): PendingAction | null {
  try {
    const raw = sessionStorage.getItem(pendingKey);
    if (!raw) return null;
    const value = JSON.parse(raw) as Partial<PendingAction> & { at?: number };
    if (typeof value.at !== 'number' || Date.now() - value.at > pendingMaxAgeMs) return null;
    if ((value.kind === 'session' || value.kind === 'passkey') && typeof value.id === 'string') return { kind: value.kind, id: value.id };
    if (value.kind === 'enroll' && typeof value.name === 'string') return { kind: 'enroll', name: value.name };
  } catch (_) {
    // A value this page did not write is not an action to resume.
  }
  return null;
}

// The sign-in sends the browser back here, and an error it ends with (RFC 6749 §4.1.2.1) arrives as
// query parameters; they are read once and taken off the address.
function takeReturnError(): string | null {
  const params = new URLSearchParams(window.location.search);
  const error = params.get('error');
  if (!error) return null;
  for (const name of ['error', 'error_description', 'error_uri']) params.delete(name);
  const query = params.toString();
  window.history.replaceState(null, '', window.location.pathname + (query ? `?${query}` : ''));
  return error;
}

// An action that asks for a stronger or fresher sign-in than the session has is answered with 401 and
// the edge login URL that asks for exactly that (RFC 9470); the page goes there, asking to be sent back
// to this very address, and keeps `action` to carry out when it is back: the user already confirmed it.
// Only a path on this origin is followed: the address is resolved the way the browser would resolve it and refused
// unless it stays here, so a response cannot send the browser elsewhere.
function followStepUp(res: Response, action: PendingAction | null, resumed: boolean, giveUp: () => void): boolean {
  if (res.status !== 401) return false;
  const location = res.headers.get('Location');
  if (!location || !location.startsWith('/')) return false;
  let login: URL;
  try {
    login = new URL(location, window.location.origin);
  } catch (_) {
    return false;
  }
  if (login.origin !== window.location.origin) return false;
  // The sign-in has just ended and the very same call is still refused: going round again would never end.
  if (resumed) {
    clearPending();
    giveUp();
    return true;
  }
  if (action) savePending(action);
  const returnTo = encodeURIComponent(window.location.pathname + window.location.search);
  window.location.assign(`${login.pathname}${login.search}${login.search ? '&' : '?'}return_to=${returnTo}`);
  return true;
}

// The API refuses a password change with `{ error: <code>, retryAfterSeconds? }`; the page owns the wording,
// so each code is a key of auth-settings.i18n.json. A refusal is kept as its code and rendered through t(),
// so it follows the language when the visitor switches it. Which field a code is shown under follows from what it says.
type PasswordRefusal = { error: string; retryAfterSeconds?: number };
type PasswordFieldErrors = { current?: PasswordRefusal; next?: PasswordRefusal; confirm?: PasswordRefusal; general?: PasswordRefusal };

async function readRefusal(res: Response): Promise<Partial<PasswordRefusal>> {
  try {
    return await res.json();
  } catch (_) {
    return {};
  }
}

const Icon = (props: { class: string; stroke?: number; children: any }) => (
  <svg class={props.class} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width={props.stroke ?? 2} stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    {props.children}
  </svg>
);
const TickIcon = () => <Icon class="account-icon-glyph" stroke={2.6}><path d="M5 12.5l4.5 4.5L19 7.5" /></Icon>;
const ChevronIcon = () => <Icon class="account-chevron"><path d="M9 5l7 7-7 7" /></Icon>;
const DotsIcon = () => (
  <svg class="account-dots" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
    <circle cx="5" cy="12" r="1.9" /><circle cx="12" cy="12" r="1.9" /><circle cx="19" cy="12" r="1.9" />
  </svg>
);

function AccountSettingsForm(props: { config: FormConfig }) {
  const { t: localized, locale: currentLocale, changeLocale } = createTranslations(props.config);
  // A language an operator added before this version has none of its new strings; the page reads them in
  // English then, where a missing one would otherwise be a blank label or a failed render.
  const t = () => ({ ...(props.config.allT?.en ?? {}), ...localized() });
  const step = props.config.step;
  const base = apiBase();

  const [sessions, setSessions] = createSignal(step.sessions ?? []);
  // The current session (the one the page is being viewed from) is always shown
  // first, regardless of the order the backend returns sessions in.
  const sortedSessions = createMemo(() => [...sessions()].sort((a, b) => Number(b.current) - Number(a.current)));
  const [passkeys, setPasskeys] = createSignal(step.passkeys ?? []);
  const passkeysEnabled = step.passkeysEnabled !== false;
  const [busySessionId, setBusySessionId] = createSignal<string | null>(null);
  const [busyPasskeyId, setBusyPasskeyId] = createSignal<string | null>(null);
  const [renamingId, setRenamingId] = createSignal<string | null>(null);
  const [renameValue, setRenameValue] = createSignal('');
  const [enrolling, setEnrolling] = createSignal(false);
  const [enrollError, setEnrollError] = createSignal(false);
  // The passkey added on this visit: the page says what it is for, once, under the list.
  const [addedPasskeyId, setAddedPasskeyId] = createSignal<string | null>(null);
  const [changingPassword, setChangingPassword] = createSignal(false);
  const [passwordErrors, setPasswordErrors] = createSignal<PasswordFieldErrors>({});
  const [passwordChanged, setPasswordChanged] = createSignal(false);
  const [deletionRequest, setDeletionRequest] = createSignal<DeletionRequest | null>(null);
  // The sign-in that was asked for has ended, one way or the other, and sent the browser back here.
  const returnError = takeReturnError();
  const [stepUpError, setStepUpError] = createSignal<string | null>(returnError);
  // What the user was doing when the sign-in took them away, to carry out once the page is up.
  const interrupted = returnError ? null : readPending();
  clearPending();
  let resumedNow = false;
  const stepUp = (res: Response, action: PendingAction | null) =>
    followStepUp(res, action, resumedNow, () => setStepUpError('step_up_failed'));

  const revokeSession = async (session: AccountSession) => {
    if (busySessionId()) return;
    if (session.current) return;
    setBusySessionId(session.id);
    try {
      const res = await fetch(`${base}sessions`, {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ targetSessionId: session.id }),
      });
      if (stepUp(res, { kind: 'session', id: session.id })) return;
      if (res.ok) {
        setSessions(sessions().filter((s) => s.id !== session.id));
      }
    } finally {
      setBusySessionId(null);
    }
  };

  // The confirmation is a modal dialog: the focus goes into it, stays in it, and returns to what opened it.
  let dialogOpener: HTMLElement | null = null;
  const openDialog = (request: DeletionRequest) => {
    dialogOpener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    setDeletionRequest(request);
  };
  const closeDialog = () => {
    setDeletionRequest(null);
    const opener = dialogOpener;
    dialogOpener = null;
    queueMicrotask(() => (opener?.isConnected ? opener : document.getElementById('account-title'))?.focus());
  };
  const keepFocusInDialog = (event: KeyboardEvent) => {
    if (event.key !== 'Tab') return;
    const buttons = Array.from((event.currentTarget as HTMLElement).querySelectorAll<HTMLElement>('button:not(:disabled)'));
    if (buttons.length === 0) return;
    const [first, last] = [buttons[0], buttons[buttons.length - 1]];
    if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
    else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
    else if (!buttons.includes(document.activeElement as HTMLElement)) { event.preventDefault(); first.focus(); }
  };

  const requestSessionDeletion = (session: AccountSession) => {
    if (busySessionId() || session.current) return;
    openDialog({ kind: 'session', session });
  };

  const startRename = (passkey: AccountPasskey) => {
    setRenamingId(passkey.id);
    setRenameValue(passkey.name ?? '');
  };

  const submitRename = async (id: string) => {
    if (busyPasskeyId()) return;
    setBusyPasskeyId(id);
    try {
      const trimmed = renameValue().trim();
      const res = await fetch(`${base}passkeys`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ credentialId: id, name: trimmed || null }),
      });
      // A rename is not resumed: the new name is only in the field the user was typing in.
      if (stepUp(res, null)) return;
      if (res.ok) {
        setPasskeys(passkeys().map((p) => (p.id === id ? { ...p, name: trimmed || undefined } : p)));
        setRenamingId(null);
      }
    } finally {
      setBusyPasskeyId(null);
    }
  };

  const deletePasskey = async (id: string) => {
    if (busyPasskeyId()) return;
    setBusyPasskeyId(id);
    try {
      const res = await fetch(`${base}passkeys`, {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ credentialId: id }),
      });
      if (stepUp(res, { kind: 'passkey', id })) return;
      if (res.ok) {
        setPasskeys(passkeys().filter((p) => p.id !== id));
        if (addedPasskeyId() === id) setAddedPasskeyId(null);
      }
    } finally {
      setBusyPasskeyId(null);
    }
  };

  const requestPasskeyDeletion = (id: string) => {
    if (busyPasskeyId()) return;
    openDialog({ kind: 'passkey', id });
  };

  const confirmDeletion = async () => {
    const request = deletionRequest();
    if (!request) return;
    const opener = dialogOpener;
    closeDialog();
    if (request.kind === 'session') await revokeSession(request.session);
    else await deletePasskey(request.id);
    // The row that opened the dialog is gone with what it listed: the heading is the place that always exists.
    if (!opener?.isConnected) document.getElementById('account-title')?.focus();
  };

  // A new passkey is named after the device it is made on ("iPhone", "Windows"), numbered when the user has one
  // called that already; the menu on its row renames it. Asking for a name first put a text field between the user
  // and the one button of this section, for a list that mostly holds a single key.
  const defaultPasskeyName = () =>
    uniqueName(deviceName(navigator.userAgent, navigator.maxTouchPoints) ?? t().unnamed_passkey ?? 'Passkey', passkeys().map((p) => p.name));

  const enroll = async (givenName?: string) => {
    if (enrolling()) return;
    const name = givenName ?? defaultPasskeyName();
    setEnrolling(true);
    setEnrollError(false);
    setAddedPasskeyId(null);
    try {
      // The body is empty, but it must be JSON: edge merges the caller context into it.
      const startRes = await fetch(`${base}passkeys/register/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      if (stepUp(startRes, { kind: 'enroll', name })) return;
      if (!startRes.ok) throw new Error('start failed');
      const { publicKeyOptions, ticket } = await startRes.json();
      const response = JSON.parse(await getRegistrationResponse(publicKeyOptions));
      const finishRes = await fetch(`${base}passkeys/register/finish`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ticket, response, name }),
      });
      if (stepUp(finishRes, { kind: 'enroll', name })) return;
      if (!finishRes.ok) throw new Error('finish failed');
      const passkey = (await finishRes.json()) as AccountPasskey;
      setPasskeys([...passkeys(), passkey]);
      setAddedPasskeyId(passkey.id);
    } catch (error) {
      if (!isPasskeyCancellation(error)) setEnrollError(true);
    } finally {
      setEnrolling(false);
    }
  };

  // The action was confirmed before the sign-in, so it is carried out, not asked about again. Adding a
  // passkey asks the browser for one, which some refuse without a click of its own: that refusal reads as
  // the user cancelling, and the button they already pressed is still there, with the same name to give.
  const resume = async (action: PendingAction) => {
    resumedNow = true;
    try {
      if (action.kind === 'session') {
        const session = sessions().find((candidate) => candidate.id === action.id);
        if (session) await revokeSession(session);
      } else if (action.kind === 'passkey') {
        await deletePasskey(action.id);
      } else {
        await enroll(action.name);
      }
    } finally {
      resumedNow = false;
    }
  };

  onMount(() => {
    if (interrupted) void resume(interrupted);
  });

  const refusalText = (refusal: PasswordRefusal | undefined) => {
    if (!refusal) return undefined;
    if (refusal.error === 'too_many_attempts' && refusal.retryAfterSeconds) {
      return t().too_many_attempts_retry.replace('{seconds}', String(refusal.retryAfterSeconds));
    }
    return t()[refusal.error] ?? t().password_change_failed;
  };

  const placePasswordRefusal = (refusal: Partial<PasswordRefusal>): PasswordFieldErrors => {
    const known = { ...refusal, error: refusal.error ?? '' };
    switch (known.error) {
      case 'current_password_incorrect':
        return { current: known };
      case 'password_not_allowed':
      case 'password_reused':
        return { next: known };
      case 'too_many_attempts':
        return { general: known };
      default:
        return { general: { error: 'password_change_failed' } };
    }
  };

  const submitPasswordChange = async (event: SubmitEvent) => {
    event.preventDefault();
    if (changingPassword()) return;
    const form = event.currentTarget as HTMLFormElement;
    const value = (name: string) => (form.elements.namedItem(name) as HTMLInputElement).value;
    const [currentPassword, newPassword, confirm] = [value('currentPassword'), value('newPassword'), value('confirm')];
    const revokeOtherSessions = (form.elements.namedItem('revokeOtherSessions') as HTMLInputElement).checked;

    setPasswordChanged(false);
    // The same rules the server applies; checking them here only saves the round trip.
    const errors: PasswordFieldErrors = {};
    try {
      if (step.passwordRegex && !new RegExp(step.passwordRegex).test(newPassword)) errors.next = { error: 'password_not_allowed' };
    } catch (_) {}
    if (newPassword !== confirm) errors.confirm = { error: 'password_mismatch' };
    setPasswordErrors(errors);
    if (errors.next || errors.confirm) return;

    setChangingPassword(true);
    try {
      const res = await fetch(`${base}password`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        // Sent only when ticked, so an unticked change is the request this page has always made.
        body: JSON.stringify({ currentPassword, newPassword, ...(revokeOtherSessions ? { revokeOtherSessions: true } : {}) }),
      });
      if (res.ok) {
        form.reset();
        setPasswordChanged(true);
        // The other sessions are gone on the server; the list above should say so rather than keep showing them.
        if (revokeOtherSessions) setSessions(sessions().filter((session) => session.current));
      } else {
        setPasswordErrors(placePasswordRefusal(await readRefusal(res)));
      }
    } catch (_) {
      setPasswordErrors({ general: { error: 'password_change_failed' } });
    } finally {
      setChangingPassword(false);
    }
  };

  // The confirmation is a dialog: Escape leaves it, like its Cancel button.
  const onKeyDown = (event: KeyboardEvent) => {
    if (event.key === 'Escape' && deletionRequest()) closeDialog();
  };
  onMount(() => document.addEventListener('keydown', onKeyDown));
  onCleanup(() => document.removeEventListener('keydown', onKeyDown));

  // On a phone the card is as tall as every other form's card and what is under the heading scrolls inside it
  // (auth-settings.css). While something is still below the lower edge the list fades there and a button scrolls to it.
  let scroller: HTMLDivElement | undefined;
  let content: HTMLDivElement | undefined;
  const [scrolls, setScrolls] = createSignal(false);
  const [moreBelow, setMoreBelow] = createSignal(false);
  const [moreAbove, setMoreAbove] = createSignal(false);
  const measure = () => {
    if (!scroller) return;
    setScrolls(scroller.scrollHeight > scroller.clientHeight + 4);
    setMoreBelow(scroller.scrollTop + scroller.clientHeight < scroller.scrollHeight - 4);
    setMoreAbove(scroller.scrollTop > 4);
  };
  const showMore = () => scroller?.scrollBy({ top: Math.max(scroller.clientHeight - 48, 48), behavior: scrollBehavior() });
  // A row that opens under the lower edge of the scroll box would open out of sight: bring it up above the faded
  // edge, as far as its top allows.
  const revealOpened = (event: Event) => {
    const fold = event.currentTarget as HTMLDetailsElement;
    if (!fold.open || !scroller) return;
    const [row, box] = [fold.getBoundingClientRect(), scroller.getBoundingClientRect()];
    // The heading pinned to the top of the box covers that much of it: the row stops under the heading, not behind it.
    const head = scroller.querySelector('.account-head');
    const pinned = head && getComputedStyle(head).position === 'sticky' ? head.getBoundingClientRect().height : 0;
    if (row.bottom > box.bottom) scroller.scrollTop += Math.max(0, Math.min(row.bottom - box.bottom + 60, row.top - box.top - pinned - 8));
  };
  onMount(() => {
    measure();
    if (!scroller || !content || typeof ResizeObserver === 'undefined') return;
    // The box changes with the window, its content with every row that opens and every passkey added or removed.
    const observer = new ResizeObserver(measure);
    observer.observe(scroller);
    observer.observe(content);
    onCleanup(() => observer.disconnect());
  });

  const passkeyName = (passkey: AccountPasskey) => passkey.name || t().unnamed_passkey;
  const sessionName = (session: AccountSession) => [session.browser, session.os].filter(Boolean).join(' · ') || t().unknown_device;
  const deletionSubject = (request: DeletionRequest) => {
    if (request.kind === 'session') return sessionName(request.session);
    const passkey = passkeys().find((candidate) => candidate.id === request.id);
    return passkey ? passkeyName(passkey) : '';
  };
  const sessionCount = () => plural(t(), 'sessions_count', sessions().length, currentLocale());

  return (
    <>
      <PageBrand logo={props.config.logo} />
      <div class="container account-container">
        <LocaleSelector config={props.config} current={currentLocale()} onChange={changeLocale} />
        <div class="account-frame">
        <div
          class="account-scroll"
          classList={{ 'account-scroll-more': moreBelow(), 'account-scroll-above': moreAbove() }}
          ref={scroller}
          onScroll={measure}
          tabindex={scrolls() ? 0 : undefined}
          role={scrolls() ? 'group' : undefined}
          aria-labelledby={scrolls() ? 'account-title' : undefined}
        >
        <div class="account-scroll-content" ref={content}>
        {/* Inside what scrolls, and pinned to its top edge while the card is tall enough to spare the room (auth-settings.css). */}
        <div class="account-head">
          <h1 id="account-title" tabindex="-1">{t().page_title}</h1>
          <UserBadge user={step.user} />
        </div>

        <Show when={stepUpError()}>
          {(error) => (
            <div class="error-text account-notice" role="alert">
              {error() === 'unmet_authentication_requirements' ? t().step_up_unavailable : t().step_up_failed}
            </div>
          )}
        </Show>

        {/* A tenant without passkey settings cannot add one, so the page does not offer it; passkeys made earlier stay listed. */}
        <Show when={passkeysEnabled || passkeys().length > 0}>
        <section class="account-section" aria-labelledby="account-passkeys-title">
          <h2 class="account-label" id="account-passkeys-title">{t().passkeys_title}</h2>
          <Show when={passkeys().length === 0 && passkeysSupported()}>
            <div class="account-promo">
              <span class="account-icon" aria-hidden="true"><span class="passkey-icon" /></span>
              <p class="account-promo-title">{t().passkey_promo_title}</p>
              <p class="account-promo-text">{t().passkey_promo_text}</p>
              <button type="button" class="btn btn-primary" disabled={enrolling()} onClick={() => enroll()}>
                {t().add_passkey_button}
              </button>
            </div>
          </Show>
          <Show when={passkeys().length === 0 && !passkeysSupported()}>
            <p class="account-empty">{t().no_passkeys}</p>
          </Show>
          <Show when={passkeys().length > 0}>
            <ul class="account-list">
              <For each={passkeys()}>
                {(passkey) => (
                  <li class="account-row">
                    <Show
                      when={renamingId() === passkey.id}
                      fallback={
                        <>
                          <span class="account-icon account-icon-on" aria-hidden="true"><TickIcon /></span>
                          <div class="account-row-info">
                            <span class="account-row-title">{passkeyName(passkey)}</span>
                            <span class="account-row-subtitle">
                              {t().passkey_added.replace('{date}', formatDay(passkey.createdAt, currentLocale()))}
                            </span>
                          </div>
                          <ActionMenu
                            triggerClass="account-menu-trigger"
                            label={t().passkey_actions.replace('{name}', passkeyName(passkey))}
                            items={[
                              { label: t().rename_button, onSelect: () => startRename(passkey) },
                              { label: t().delete_button, onSelect: () => requestPasskeyDeletion(passkey.id), disabled: busyPasskeyId() === passkey.id },
                            ]}
                          >
                            <DotsIcon />
                          </ActionMenu>
                        </>
                      }
                    >
                      <form class="account-rename" onSubmit={(event) => { event.preventDefault(); void submitRename(passkey.id); }}>
                        <input
                          class="input-field"
                          type="text"
                          aria-label={t().rename_label}
                          value={renameValue()}
                          onInput={(e) => setRenameValue(e.currentTarget.value)}
                          onKeyDown={(e) => { if (e.key === 'Escape') { e.stopPropagation(); setRenamingId(null); } }}
                          autocomplete="off"
                          ref={(input) => queueMicrotask(() => { input.focus(); input.select(); })}
                        />
                        <div class="account-rename-actions">
                          <button type="submit" class="btn btn-primary" disabled={busyPasskeyId() === passkey.id}>
                            {t().save_button}
                          </button>
                          <button type="button" class="btn btn-secondary" onClick={() => setRenamingId(null)}>
                            {t().cancel_button}
                          </button>
                        </div>
                      </form>
                    </Show>
                  </li>
                )}
              </For>
            </ul>
            <Show when={addedPasskeyId()}>
              <p class="account-note" role="status">{t().passkey_added_note}</p>
            </Show>
            <Show when={passkeysEnabled}>
              <Show
                when={passkeysSupported()}
                fallback={<p class="account-note">{t().passkeys_unsupported}</p>}
              >
                <button type="button" class="btn btn-secondary" disabled={enrolling()} onClick={() => enroll()}>
                  {t().add_another_passkey_button}
                </button>
              </Show>
            </Show>
          </Show>
          <Show when={enrollError()}>
            <div class="error-text account-enroll-error" role="alert">{t().enroll_failed}</div>
          </Show>
        </section>
        </Show>

        <section class="account-section" aria-labelledby="account-other-title">
          <h2 class="account-label" id="account-other-title">{t().other_title}</h2>
          <div class="account-group">
            <details class="account-fold" onToggle={revealOpened}>
              <summary>
                <span class="account-fold-title">{t().sessions_title}</span>
                <span class="account-fold-value">{sessions().length === 0 ? t().no_sessions : sessionCount()}</span>
                <ChevronIcon />
              </summary>
              <div class="account-fold-body">
                <Show when={sessions().length === 0}>
                  <p class="account-empty">{t().no_sessions}</p>
                </Show>
                <ul class="account-sessions">
                  <For each={sortedSessions()}>
                    {(session) => (
                      <li class="account-session">
                        <div class="account-row-info">
                          <span class="account-row-title" id={`account-session-${session.id}`}>
                            {sessionName(session)}
                            <Show when={session.current}>
                              <span class="account-badge">{t().current_session_badge}</span>
                            </Show>
                          </span>
                          <span class="account-row-subtitle">
                            {t().session_signed_in.replace('{date}', formatDay(session.createdAt, currentLocale(), true))}
                          </span>
                          <span class="account-row-subtitle">
                            {t().expires_label.replace('{date}', formatDay(session.expiresAt, currentLocale()))}
                          </span>
                        </div>
                        <Show when={!session.current}>
                          <button
                            type="button"
                            class="btn btn-secondary account-row-action"
                            // Every row's button reads "Sign out": the row's title says of which session.
                            aria-describedby={`account-session-${session.id}`}
                            disabled={busySessionId() === session.id}
                            onClick={() => requestSessionDeletion(session)}
                          >
                            {t().revoke_button}
                          </button>
                        </Show>
                      </li>
                    )}
                  </For>
                </ul>
              </div>
            </details>

            <Show when={step.hasPassword}>
              <details class="account-fold" onToggle={revealOpened}>
                <summary>
                  <span class="account-fold-title">{t().password_title}</span>
                  <span class="account-fold-value">{t().password_row_action}</span>
                  <ChevronIcon />
                </summary>
                <div class="account-fold-body">
                  <form class="account-password-form" onSubmit={submitPasswordChange}>
                    <PasswordInput
                      id="currentPassword"
                      name="currentPassword"
                      label={t().current_password_label}
                      autocomplete="current-password"
                      error={refusalText(passwordErrors().current)}
                      showLabel={t().show_password}
                      hideLabel={t().hide_password}
                      onInput={() => setPasswordErrors({ ...passwordErrors(), current: undefined })}
                    />
                    <PasswordInput
                      id="newPassword"
                      name="newPassword"
                      label={t().new_password_label}
                      autocomplete="new-password"
                      error={refusalText(passwordErrors().next)}
                      showLabel={t().show_password}
                      hideLabel={t().hide_password}
                      onInput={() => setPasswordErrors({ ...passwordErrors(), next: undefined })}
                    />
                    <PasswordInput
                      id="confirm"
                      name="confirm"
                      label={t().confirm_password_label}
                      autocomplete="new-password"
                      error={refusalText(passwordErrors().confirm)}
                      showLabel={t().show_password}
                      hideLabel={t().hide_password}
                      onInput={() => setPasswordErrors({ ...passwordErrors(), confirm: undefined })}
                    />
                    <label class="account-checkbox">
                      <input type="checkbox" id="revokeOtherSessions" name="revokeOtherSessions" />
                      <span>{t().sign_out_other_sessions}</span>
                    </label>
                    <Show when={passwordErrors().general}>
                      <div class="error-text error-text-block" role="alert">{refusalText(passwordErrors().general)}</div>
                    </Show>
                    <Show when={passwordChanged()}>
                      <div class="account-password-done" role="status">{t().password_changed}</div>
                    </Show>
                    <button type="submit" class="btn btn-primary" disabled={changingPassword()}>
                      {t().change_password_button}
                    </button>
                  </form>
                </div>
              </details>
            </Show>
          </div>
        </section>

        <button type="button" class="btn btn-secondary account-go-back" onClick={() => history.back()}>
          {t().go_back_button}
        </button>
        </div>
        </div>
        <Show when={moreBelow()}>
          <button type="button" class="account-more" onClick={showMore}>
            {t().more_below}
            <Icon class="account-more-arrow" stroke={2.4}><path d="M6 9l6 6 6-6" /></Icon>
          </button>
        </Show>
        </div>

        <Show when={deletionRequest()}>
          {(request) => (
            <div
              class="confirmation-backdrop"
              role="presentation"
              onClick={(event) => { if (event.target === event.currentTarget) closeDialog(); }}
            >
              <div
                class="confirmation-dialog"
                role="dialog"
                aria-modal="true"
                aria-labelledby="confirmation-title"
                aria-describedby="confirmation-text"
                onKeyDown={keepFocusInDialog}
              >
                {/* The heading asks the question and the line under it says about which row: the dialog covers the list,
                    and "Confirm" over a button "Confirm" told a screen reader nothing. */}
                <h2 id="confirmation-title">
                  {request().kind === 'session' ? t().delete_session_confirm : t().delete_passkey_confirm}
                </h2>
                <p id="confirmation-text" class="confirmation-subject">{deletionSubject(request())}</p>
                <div class="confirmation-actions">
                  <button
                    type="button"
                    class="btn btn-secondary"
                    ref={(button) => queueMicrotask(() => button.focus())}
                    onClick={closeDialog}
                  >
                    {t().cancel_button}
                  </button>
                  <button
                    type="button"
                    class="btn btn-primary"
                    disabled={request().kind === 'session'
                      ? busySessionId() === request().session.id
                      : busyPasskeyId() === request().id}
                    onClick={confirmDeletion}
                  >
                    {request().kind === 'session' ? t().revoke_button : t().delete_button}
                  </button>
                </div>
              </div>
            </div>
          )}
        </Show>
      </div>
    </>
  );
}

const config = window.__VERSOLA_FORM__;
const root = document.getElementById('versola-form-root');
if (config && root) {
  render(() => <AccountSettingsForm config={config} />, root);
}
