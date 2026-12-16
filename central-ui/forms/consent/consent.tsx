import { render } from 'solid-js/web';
import { createSignal, onCleanup, onMount, Show } from 'solid-js';
import { PageBrand } from '../shared/brand';
import { pickClientName } from '../shared/client-name';
import { LocaleSelector, createTranslations } from '../shared/locale';
import type { BaseFormConfig } from '../shared/config';

type ConsentScope = {
  scope: string;
  description?: string;
  descriptionLocalizations?: Record<string, string>;
  claims: string[];
  claimLocalizations?: Record<string, string>[];
  deselectable: boolean;
};

type ConsentStep = {
  type: 'consent';
  clientName?: string;
  /** The client's name in every locale it is stored in; the card picks by the current language. */
  clientNames?: Record<string, string>;
  logoUri?: string;
  /** The signed-in user, when the server knows how to name them: shown so they can see whose account is being shared. */
  user?: { name?: string; identifier?: string; picture?: string };
  policyUri?: string;
  tosUri?: string;
  scopes: ConsentScope[];
  allowPartial: boolean;
  denyUri: string;
};

interface FormConfig extends BaseFormConfig {
  step: ConsentStep;
  error?: string;
}

declare global {
  interface Window {
    __VERSOLA_FORM__?: FormConfig;
  }
}

// The partner's icon at the top of the card: its logo, or its initial on a tile in the theme colour
// when it has none (or it fails to load). Icon only, never a text logo.
function ClientIcon(props: { logoUri?: string; name?: string }) {
  const [failed, setFailed] = createSignal(false);
  const initial = () => Array.from(props.name?.trim() ?? '')[0]?.toLocaleUpperCase();
  return (
    <Show
      when={props.logoUri && !failed()}
      fallback={<Show when={initial()}>{(letter) => <div class="consent-icon consent-icon-initial" aria-hidden="true">{letter()}</div>}</Show>}
    >
      <div class="consent-icon" aria-hidden="true">
        <img src={props.logoUri} alt="" referrerpolicy="no-referrer" onError={() => setFailed(true)} />
      </div>
    </Show>
  );
}

function UserBadge(props: { user: NonNullable<ConsentStep['user']>; label: string }) {
  const [failed, setFailed] = createSignal(false);
  const shown = () => props.user.name || props.user.identifier || '';
  const initial = () => Array.from(shown().trim())[0]?.toLocaleUpperCase() ?? '';
  return (
    <div class="consent-user">
      <Show
        when={props.user.picture && !failed()}
        fallback={<div class="consent-avatar" aria-hidden="true">{initial()}</div>}
      >
        <img class="consent-avatar" src={props.user.picture} alt="" referrerpolicy="no-referrer" onError={() => setFailed(true)} />
      </Show>
      <div class="consent-user-text">
        <span class="consent-user-label">{props.label}</span>
        <span class="consent-user-name">{shown()}</span>
      </div>
    </div>
  );
}

function ConsentForm(props: { config: FormConfig }) {
  const { t, locale: currentLocale, changeLocale } = createTranslations(props.config);
  const step = props.config.step;
  const scopes = step.scopes ?? [];

  // Non-deselectable scopes are always submitted; the rest start selected and the user may
  // opt out of them when the client allows a partial grant.
  const [selected, setSelected] = createSignal(new Set(scopes.map(s => s.scope)));
  const toggle = (scope: string) => {
    const next = new Set(selected());
    if (next.has(scope)) next.delete(scope); else next.add(scope);
    setSelected(next);
  };
  // The translated sentence keeps its `{client}` placeholder; splitting on it lets the name be
  // rendered as an element while the surrounding words stay translatable. Odd indices are the name.
  const clientName = () => pickClientName(currentLocale(), step.clientName, step.clientNames, props.config.defaultLocale);
  const descriptionParts = () => {
    const name = clientName() ?? t().unknown_client ?? 'An application';
    const parts = (t().description ?? '{client} wants to access your account.').split('{client}');
    return parts.flatMap((part, index) => index < parts.length - 1 ? [part, name] : [part]);
  };
  const grantedScope = () => scopes.filter(s => selected().has(s.scope)).map(s => s.scope).join(' ');
  const scopeDescription = (scope: ConsentScope) =>
    scope.descriptionLocalizations?.[currentLocale()] || scope.description || scope.scope;
  // A claim worded like its scope ("Postal address" under "Postal address") says nothing new.
  const claimDescriptions = (scope: ConsentScope) =>
    (scope.claimLocalizations ?? []).map((localizations, index) =>
      localizations[currentLocale()] || scope.claims[index] || '',
    ).filter(claim => claim && claim.trim().toLowerCase() !== scopeDescription(scope).trim().toLowerCase());

  // On a phone the list scrolls inside the card (consent.css). How many scopes are still below its
  // edge is counted here and said in words, because a phone draws no scrollbar to say it.
  let list: HTMLDivElement | undefined;
  const [below, setBelow] = createSignal(0);
  const [scrolls, setScrolls] = createSignal(false);
  const measure = () => {
    if (!list) return;
    const edge = list.getBoundingClientRect().bottom;
    setScrolls(list.scrollHeight - list.clientHeight > 1);
    setBelow(Array.from(list.querySelectorAll('.consent-scope')).filter(item => item.getBoundingClientRect().bottom > edge + 4).length);
  };
  const showMore = () => list?.scrollBy({ top: Math.max(list.clientHeight - 48, 48), behavior: 'smooth' });
  onMount(() => {
    measure();
    if (!list || typeof ResizeObserver === 'undefined') return;
    // The list's own box changes with the window, its content with the language and the font.
    const observer = new ResizeObserver(measure);
    observer.observe(list);
    if (list.firstElementChild) observer.observe(list.firstElementChild);
    onCleanup(() => observer.disconnect());
  });

  return (
    <>
      <PageBrand logo={props.config.logo} />
    <div class="container">
      <LocaleSelector config={props.config} current={currentLocale()} onChange={changeLocale} />
      <ClientIcon logoUri={step.logoUri} name={clientName()} />
      <h1>{t().title}</h1>
      <p class="consent-description">
        {descriptionParts().map((part, index) => index % 2 === 1 ? <strong class="consent-client">{part}</strong> : part)}
      </p>
      <Show when={step.user && (step.user.name || step.user.identifier)}>
        <UserBadge user={step.user!} label={t().signed_in_as ?? 'Signed in as'} />
      </Show>
      <Show when={props.config.error}>
        <div class="error-text error-text-block" role="alert">{t()[props.config.error!] ?? props.config.error}</div>
      </Show>
      <form method="post" class="consent-grant">
        <input type="hidden" name="csrf" value={props.config.csrf ?? ''} />
        <input type="hidden" name="scope" value={grantedScope()} />
        <div class="consent-scopes-frame">
        <div
          class="consent-scopes-container"
          classList={{ 'consent-scopes-more': below() > 0 }}
          ref={list}
          onScroll={measure}
          // Reachable by keyboard where no checkbox inside can take the focus (nothing is optional).
          tabindex={scrolls() ? 0 : undefined}
          role={scrolls() ? 'group' : undefined}
          aria-label={scrolls() ? t().scopes_label ?? 'Requested scopes' : undefined}
        >
          <ul class="consent-scopes" aria-label={t().scopes_label ?? 'Requested scopes'}>
            {scopes.map(s => (
              <li class="consent-scope">
                <label class="consent-scope-label">
                  <input
                    type="checkbox"
                    checked={selected().has(s.scope)}
                    disabled={!(step.allowPartial && s.deselectable)}
                    onChange={() => toggle(s.scope)}
                  />
                  <span>
                    <span class="consent-scope-name">{scopeDescription(s)}</span>
                    <Show when={claimDescriptions(s).length > 0}>
                      <span class="consent-scope-claims">{claimDescriptions(s).join(', ')}</span>
                    </Show>
                  </span>
                  <Show when={step.allowPartial && !s.deselectable}>
                    <span class="consent-scope-required">{t().required ?? 'Required'}</span>
                  </Show>
                </label>
              </li>
            ))}
          </ul>
        </div>
        <Show when={below() > 0}>
          <button type="button" class="consent-more" onClick={showMore}>
            {(t().more_below ?? '{count} more below').replace('{count}', String(below()))}
            <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><path d="M8 3v10M3.5 8.5 8 13l4.5-4.5" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" /></svg>
          </button>
        </Show>
        </div>
        <button type="submit" formAction={`/challenge/consent?ui_locale=${currentLocale()}`} class="btn btn-primary">
          {t().allow_button}
        </button>
      </form>
      <form method="post" class="consent-deny" action={`/challenge/consent/deny?ui_locale=${currentLocale()}`}>
        <input type="hidden" name="csrf" value={props.config.csrf ?? ''} />
        <button type="submit" class="btn btn-secondary btn-quiet">{t().deny_button}</button>
      </form>
      <Show when={step.policyUri || step.tosUri}>
        <p class="consent-legal">
          <Show when={step.policyUri}>
            {uri => <a href={uri()} target="_blank" rel="noopener noreferrer">{t().policy_link}</a>}
          </Show>
          <Show when={step.policyUri && step.tosUri}><span> · </span></Show>
          <Show when={step.tosUri}>
            {uri => <a href={uri()} target="_blank" rel="noopener noreferrer">{t().tos_link}</a>}
          </Show>
        </p>
      </Show>
    </div>
    </>
  );
}

const config = window.__VERSOLA_FORM__;
const root = document.getElementById('versola-form-root');
if (config && root) {
  render(() => <ConsentForm config={config} />, root);
}
