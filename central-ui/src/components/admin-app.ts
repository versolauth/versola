import { LitElement, html, css } from 'lit';
import { customElement, property, query, state } from 'lit/decorators.js';
import { theme, resetStyles } from '../styles/theme';
import { bannerStyles, buttonStyles } from '../styles/components';
import { statusIcon } from './status-icon';
import type { NavItem, VersolaNavigation } from './navigation';
import { configureCentralApi, fetchMyPermissions, resolveBaseUrl } from '../utils/central-api';
import { watchSystemTheme } from '../utils/theme';
import { EMPTY_RECORD_ROUTE, RESERVED_ROUTE_PARAMS, type RecordRoute } from '../utils/record-route';

import './navigation';
// Imported directly (not just transitively via navigation) because the splash
// screen renders the logo without the nav being on the page.
import './versola-logo';
// Likewise: the access-denied state renders a content-header without any list
// component on the page to pull it in.
import './content-header';
import './clients-list';
import './scopes-list';
import './permissions-list';
import './resources-list';
import './partners-list';
import './roles-list';
import './tenants-list';
import './edges-list';
import './cells-list';
import './users-list';
import './forms-list';
import './themes-list';
import './security-settings';
import './otp-templates-list';
import './authorization-details-list';
import './keys-metadata';
import './system-settings';
import './delivery-settings';

// The account settings page is auth's self-service surface (served by edge at
// /resources/auth/settings), not part of the console's own /central API.
// Resolved against resolveBaseUrl() — the same origin API calls and the login
// redirect already use — rather than a bare root-relative path: that's correct
// both for the standard deployment (edge and the console share an origin via
// nginx, so resolveBaseUrl() falls back to window.location.origin) and for a
// deployment that puts edge on its own host (which already has to set the
// api-url attribute for API calls to reach it; this link then follows suit).
//
// Dev is the exception. vite's dev server sits at "/" (localhost:3000) and
// proxies to edge without api-url being set, so resolveBaseUrl() would still
// resolve to localhost:3000 here. A full-page navigation there gets proxied
// *content*, but the browser's actual origin stays localhost:3000 — which
// isn't in bootstrap.passkey.origins (dev/env.conf), so WebAuthn calls on the
// page reject it as an untrusted origin. Point at edge's dev address directly
// to sidestep the proxy for this one link.
function accountSettingsUrl(): string {
  return import.meta.env.DEV
    ? 'http://localhost:9005/resources/auth/settings'
    : new URL('/resources/auth/settings', resolveBaseUrl()).toString();
}

// Edge's preset-scoped logout route. Unlike accountSettingsUrl above, dev
// needs no special case here: nothing on the way to a logged-out state
// performs a WebAuthn ceremony, so it doesn't matter that a full-page
// navigation to a proxied path leaves the browser at vite's own origin —
// resolveBaseUrl() already resolves to that same origin there (api-url isn't
// set in dev) and vite's `/logout/` proxy rule forwards it correctly either
// way. Using resolveBaseUrl() here too just keeps this consistent with
// accountSettingsUrl for a deployment where edge sits on its own host.
function logoutUrl(): string {
  return new URL('/logout/central-admin', resolveBaseUrl()).toString();
}

@customElement('versola-admin')
export class VersolaAdmin extends LitElement {
  @property({ type: String, attribute: 'api-url' }) apiUrl: string | null = null;
  // Where to send an unauthenticated visitor. Defaults (in central-api) to the
  // central-admin preset's edge login; override only if this console is ever
  // wired to a different preset.
  @property({ type: String, attribute: 'login-url' }) loginUrl: string | null = null;
  // 'prefix' (default): the console is reached via the /central/{x} shortcut,
  // relying on an external proxy (Vite dev server / gateway nginx) to rewrite
  // it to edge's real /resources/central/{x} route -- local dev, docker-local,
  // and path-based prod all use this. 'direct': the console has its own
  // origin (e.g. k8s, see #222) and calls edge's real route outright. See
  // centralResourcePath in central-api.ts.
  @property({ type: String, attribute: 'console-mode' }) consoleMode: 'prefix' | 'direct' = 'prefix';
  @state() private currentView: NavItem = 'clients';
  /** What an old bookmark was renamed to; shown once above the page it landed on. */
  @state() private legacyNotice: string | null = null;
  /** Mobile drawer state; ignored by the layout above the 768px breakpoint. */
  @state() private navOpen = false;
  @query('.main-content') private mainContent?: HTMLElement;
  @query('versola-navigation') private navigationEl?: VersolaNavigation;
  @state() private currentTenantId: string | null = null;
  @state() private clientToExpandOnLoad: string | null = null;
  /** The record a section has open (`id`), the group it edits, whether it is creating one, and
    * whether the panel is shown as a page: mirrored in the URL so a reload restores the panel. */
  @state() private recordRoute: RecordRoute = EMPTY_RECORD_ROUTE;
  /** The query parameters the selected tab's `recordRoute.params` put in the URL, so they can be taken out again. */
  private routeParamKeys = new Set<string>();

  // Permission state resolved from /permissions/me
  @state() private adminPermissions: Set<string> = new Set();
  /** False until /permissions/me has resolved once.
    *
    * Distinguishes "not loaded yet" from "loaded, and this admin has no
    * permissions" — both of which are an empty adminPermissions set. Without
    * it the app renders its shell and an "Access Denied" panel during the very
    * first request, which for an unauthenticated visitor flashes on screen
    * just before the redirect to login lands.
    */
  @state() private permissionsLoaded = false;
  // Tenant IDs accessible to this admin (null = all tenants visible)
  @state() private allowedTenantIds: string[] | null = null;
  /** Reported by /permissions/me. Defaults to true so a failed load hides
    * non-prod-only affordances rather than exposing them. */
  @state() private isProd = true;

  /** Mirrors the 768px breakpoint in navigation.ts's media query. Kept in sync
    * by hand — if that breakpoint moves, move this one too. */
  private readonly mobileQuery = window.matchMedia('(max-width: 768px)');

  /** Escape closes the drawer — expected of anything overlaying the page, and
    * the only keyboard-reachable way out for someone who opened it. */
  private readonly handleKeyDown = (event: KeyboardEvent) => {
    if (event.key === 'Escape' && this.navOpen) {
      this.closeNav();
    }
  };

  /** Growing past the breakpoint (a phone rotated to landscape can exceed
    * 768px) turns the drawer back into a static sidebar. Leaving navOpen set
    * would then spring the drawer open on the way back to portrait, so reset
    * it while it can't be seen. */
  private readonly handleBreakpointChange = (event: MediaQueryListEvent) => {
    if (!event.matches) {
      this.navOpen = false;
    }
  };

  private readonly handlePopState = () => {
    this.loadLocationState();
  };

  /** Stops following the OS colour scheme (see watchSystemTheme). */
  private unwatchSystemTheme: () => void = () => {};

  connectedCallback() {
    super.connectedCallback();
    this.applyApiConfig();
    this.loadLocationState();
    void this.loadPermissions();
    window.addEventListener('popstate', this.handlePopState);
    window.addEventListener('keydown', this.handleKeyDown);
    this.observeBreakpoint(true);
    this.unwatchSystemTheme = watchSystemTheme();
  }

  disconnectedCallback() {
    window.removeEventListener('popstate', this.handlePopState);
    window.removeEventListener('keydown', this.handleKeyDown);
    this.observeBreakpoint(false);
    this.unwatchSystemTheme();
    super.disconnectedCallback();
  }

  /** Subscribes/unsubscribes to breakpoint changes.
    *
    * MediaQueryList only gained addEventListener in Safari 14; older iOS has
    * just the deprecated addListener. Calling the modern API there throws a
    * TypeError right inside connectedCallback, which would break component
    * setup rather than merely the drawer — so it's feature-detected.
    */
  private observeBreakpoint(subscribe: boolean) {
    const query = this.mobileQuery;
    if (typeof query.addEventListener === 'function') {
      if (subscribe) query.addEventListener('change', this.handleBreakpointChange);
      else query.removeEventListener('change', this.handleBreakpointChange);
      return;
    }
    if (subscribe) query.addListener(this.handleBreakpointChange);
    else query.removeListener(this.handleBreakpointChange);
  }

  updated(changed: Map<string, unknown>) {
    if (changed.has('apiUrl') || changed.has('loginUrl') || changed.has('consoleMode')) {
      this.applyApiConfig();
      void this.loadPermissions();
    }

    if (changed.has('currentView') || changed.has('currentTenantId') || changed.has('recordRoute')) {
      this.persistLocationState();
    }
  }

  static styles = [
    resetStyles,
    theme,
    bannerStyles,
    buttonStyles,
    css`
      :host {
        display: block;
        min-height: 100vh;
        background: var(--bg-page);
        color: var(--text-primary);
      }

      /* A flex row so versola-navigation's sticky sidebar — sized only by its
         own content plus stretch, not by an explicit height — is given the
         row's actual height (align-items defaults to stretch). See the
         comment on versola-navigation's :host for why this matters. */
      .app-layout {
        display: flex;
        min-height: 100vh;
      }

      .app-splash {
        display: flex;
        align-items: center;
        justify-content: center;
        min-height: 100vh;
        /* Held only for as long as /permissions/me is in flight, so it fades in
           rather than flashing on a fast response. */
        animation: splash-fade-in 0.4s ease both;
      }

      @keyframes splash-fade-in {
        from { opacity: 0; }
        to { opacity: 1; }
      }

      @media (prefers-reduced-motion: reduce) {
        .app-splash {
          animation: none;
        }
      }

      .main-content {
        flex: 1 1 auto;
        padding: 2rem;
        padding-right: calc(2rem + var(--panel-inset, 0rem));
        transition: padding-right 0.15s ease;
        max-width: 1400px;
        min-width: 0; /* let children shrink instead of overflowing */
      }

      @media (prefers-reduced-motion: reduce) {
        .main-content {
          transition: none;
        }
      }

      /* Focus is moved here programmatically when the drawer closes (see
         closeNav). It still needs to be *visible* — a keyboard user shouldn't
         be left wondering where focus went — but .main-content spans the full
         page, so a static outline around it reads as a stray border around the
         whole screen rather than a focus indicator, especially since it never
         goes away until focus moves again. Faded flash instead: felt at the
         moment focus lands, gone a moment later.
         :focus-visible rather than :focus as a side benefit: it only fires
         from keyboard-driven closes (Escape, the drawer's own ✕). Clicking the
         backdrop with a mouse skips it, since the mouse user just watched the
         drawer close and doesn't need the same cue. */
      .main-content:focus-visible {
        outline: none;
        animation: focus-flash 0.6s ease-out;
      }

      @keyframes focus-flash {
        from { box-shadow: inset 0 0 0 2px var(--accent); }
        to { box-shadow: inset 0 0 0 2px transparent; }
      }

      @media (prefers-reduced-motion: reduce) {
        .main-content:focus-visible {
          animation: none;
          outline: 2px solid var(--accent);
          outline-offset: -2px;
        }
      }

      /* The backdrop only exists on mobile, where the sidebar is an off-canvas
         drawer. On desktop the sidebar is always visible, so nothing overlays
         the page. The drawer toggle itself lives in content-header, inline with
         each screen's title — see the comments on handleOpenNav/handleCloseNav. */
      .nav-backdrop {
        display: none;
      }

      @media (max-width: 768px) {
        /* versola-navigation switches back to position: fixed below the
           breakpoint (see its own styles), which takes it out of flow — so
           .main-content, as the only remaining flex child, naturally takes
           the full row width without an explicit margin-left override. */
        .main-content {
          padding: 1rem;
        }

        .nav-backdrop.visible {
          display: block;
          position: fixed;
          inset: 0;
          z-index: var(--z-backdrop);
          background: var(--backdrop);
        }
      }
    `,
  ];

  private async loadPermissions() {
    try {
      const response = await fetchMyPermissions();
      const central = response.resources['central'];
      this.adminPermissions = new Set(central?.permissions ?? []);
      this.allowedTenantIds = this.adminPermissions.size > 0 ? null : [];
      this.isProd = response.isProd;
    } catch {
      this.adminPermissions = new Set();
      this.allowedTenantIds = [];
      this.isProd = true;
    } finally {
      // Deliberately never runs on the unauthenticated path: a 401 hands off to
      // a top-level navigation and fetchMyPermissions' promise never settles,
      // so the splash below stays up until the browser leaves for the login
      // page — instead of briefly swapping in the console and an Access Denied.
      this.permissionsLoaded = true;
    }
  }

  private hasPermission(view: NavItem): boolean {
    const p = this.adminPermissions;
    switch (view) {
      case 'tenants':
        return p.has('tenants:read');
      case 'edges':
      case 'cells':
        return p.has('edges:read');
      case 'keys':
        return p.has('jwks:read');
      case 'clients':
      case 'scopes':
        return p.has('oauth:read');
      case 'permissions':
      case 'roles':
        return p.has('access:read');
      case 'resources':
        return p.has('resources:read');
      case 'partners':
        return p.has('partners:read');
      case 'security':
      case 'otp-templates':
      case 'authorization-details':
      case 'system-settings':
      case 'delivery':
        return p.has('security:read');
      case 'users':
        return p.has('users:read');
      case 'forms':
      case 'themes':
        return p.has('forms:read');
      default:
        return false;
    }
  }

  /** Whether the admin may perform mutations (create/edit/delete) for the given view. */
  private canManage(view: NavItem): boolean {
    const p = this.adminPermissions;
    switch (view) {
      case 'tenants':
        return p.has('tenants:manage');
      case 'edges':
      case 'cells':
        return p.has('edges:manage');
      case 'keys':
        return p.has('jwks:manage');
      case 'clients':
      case 'scopes':
        return p.has('oauth:manage');
      case 'permissions':
      case 'roles':
        return p.has('access:manage');
      case 'resources':
        return p.has('resources:manage');
      case 'partners':
        return p.has('partners:manage');
      case 'security':
      case 'otp-templates':
      case 'authorization-details':
      case 'system-settings':
      case 'delivery':
        return p.has('security:manage');
      case 'users':
        return p.has('users:manage');
      case 'forms':
      case 'themes':
        return p.has('forms:manage');
      default:
        return false;
    }
  }

  /** Whether the admin may perform client secret operations (rotate / delete previous secret). */
  private get canManageSecrets(): boolean {
    return this.adminPermissions.has('oauth:secrets');
  }

  private handleNavChange(e: CustomEvent) {
    this.legacyNotice = null;
    this.currentView = e.detail.item;
    this.recordRoute = EMPTY_RECORD_ROUTE;
    // Picking a destination on mobile should reveal it, not leave the drawer
    // covering the screen. No-op on desktop, where the drawer is never open.
    this.closeNav();
  }

  /** Handles the `open-nav` event bubbling out of a versola-nav-toggle.
    *
    * The drawer toggle used to be a `position: fixed` button owned by this
    * component. Being pinned to the viewport, it sat on top of whatever the
    * page happened to be scrolled to — covering card headings mid-page, and
    * covering the drawer's own logo once opened. It now lives inline with each
    * screen's title, so it scrolls with the page like any other content.
    *
    * Opening and closing are separate events rather than one toggle: the open
    * button sits in page headers (which are scattered across a dozen
    * components) while closing happens from inside the drawer, the backdrop,
    * or Escape. Splitting them means the open button never needs to know
    * whether the drawer is open, so no drawer state has to be threaded down
    * through every screen.
    *
    * Focus is moved into the drawer once it's rendered open: the toggle that
    * triggered this lives in <main>, after the drawer in DOM order, and stays
    * focused by default. A keyboard user tabbing from there would continue
    * through the rest of main's content — which the backdrop now visually
    * covers — rather than landing anywhere inside the panel that just opened.
    */
  private handleOpenNav = () => {
    this.navOpen = true;
    void this.updateComplete.then(async () => {
      // Waiting on this component's own updateComplete isn't enough: setting
      // .open on versola-navigation schedules *its* update as a separate,
      // independently-batched microtask, which may not have run yet. Without
      // this, .brand-close can still be undefined when focusClose() runs.
      await this.navigationEl?.updateComplete;
      this.navigationEl?.focusClose();
    });
  };

  private handleCloseNav = () => {
    this.closeNav();
  };

  /** Closes the mobile drawer, moving focus somewhere still visible.
    *
    * The element that triggered the close (a nav item) is inside the drawer,
    * which becomes `visibility: hidden` — leaving focus on it would strand
    * keyboard and screen-reader users on an unreachable element.
    *
    * Focus lands on <main> rather than the toggle button that opened the
    * drawer: that button now lives inside versola-nav-toggle's shadow root,
    * which this component can't reach without reaching through another
    * component's internals. <main> is a stable, always-present target, and
    * landing there puts a screen reader at the top of the content the user
    * just navigated to — arguably a better destination than the button anyway.
    *
    * preventScroll matters: focus() scrolls its target into view by default,
    * which would yank a scrolled page back to the top every time the drawer is
    * dismissed without navigating anywhere (✕, backdrop, Escape).
    *
    * Returns early when already closed, so this never runs on desktop.
    */
  private closeNav() {
    if (!this.navOpen) return;
    this.navOpen = false;
    void this.updateComplete.then(() => {
      this.mainContent?.focus({ preventScroll: true });
    });
  }

  /** Views the console had before G2: a bookmark to one lands on its successor, with a note. */
  private static readonly RENAMED_VIEWS: Readonly<Record<string, { view: NavItem; notice: string }>> = {
    challenges: { view: 'security', notice: 'Challenges & Security is now Security.' },
    'well-known': { view: 'keys', notice: 'Well Known is now Keys & metadata.' },
    locales: { view: 'system-settings', notice: 'Locales live under System settings.' },
  };

  private static readonly VIEWS: ReadonlySet<NavItem> = new Set<NavItem>(['security', 'clients', 'resources', 'partners', 'scopes', 'permissions', 'roles', 'otp-templates', 'authorization-details', 'tenants', 'edges', 'cells', 'users', 'keys', 'system-settings', 'delivery', 'forms', 'themes']);

  /** The views whose records belong to the selected tenant: switching it closes the open record.
    * A global view keeps its record (the selector also fires on load, picking the first tenant). */
  private static readonly TENANT_SCOPED_VIEWS: ReadonlySet<NavItem> = new Set(['clients', 'scopes', 'permissions', 'resources', 'partners', 'roles', 'security', 'otp-templates', 'authorization-details', 'themes']);

  private handleTenantChange(e: CustomEvent) {
    if (e.detail.tenantId !== this.currentTenantId && VersolaAdmin.TENANT_SCOPED_VIEWS.has(this.currentView)) {
      this.recordRoute = EMPTY_RECORD_ROUTE;
    }
    this.currentTenantId = e.detail.tenantId;
  }

  /** A section opened, edited, created or closed a record: the URL follows. A field the event
    * leaves out keeps its value, so a section can set `edit` without repeating `id`. */
  private handleRecordRoute = (e: CustomEvent<Partial<RecordRoute>>) => {
    const next = { ...this.recordRoute, ...e.detail };
    // Another record (or none) does not keep the tab of the one before it, and another tab does not keep the view state of the last.
    if (e.detail.id !== undefined && e.detail.id !== this.recordRoute.id && !('tab' in e.detail)) next.tab = null;
    if (!('params' in e.detail) && (('tab' in e.detail && e.detail.tab !== this.recordRoute.tab) || !next.tab)) next.params = {};
    this.recordRoute = next;
  };

  private applyApiConfig() {
    // Always pass both — passing loginUrl even when null lets configureCentralApi
    // reset it to the default if a previously-set login-url attribute is cleared,
    // rather than leaving the old value stuck.
    configureCentralApi({
      baseUrl: this.apiUrl,
      loginUrl: this.loginUrl,
      consoleMode: this.consoleMode,
    });
  }

  private loadLocationState() {
    const params = new URL(window.location.href).searchParams;
    const urlView = params.get('view');
    const urlTenantId = params.get('tenant');
    const expandClient = params.get('expandClient');
    // The old deep link to an edge; `id` is what every section reads now.
    const recordId = params.get('id') ?? params.get('expandEdge');

    const renamed = urlView ? VersolaAdmin.RENAMED_VIEWS[urlView] : undefined;
    if (renamed) {
      this.currentView = renamed.view;
      this.legacyNotice = renamed.notice;
    } else if (urlView && VersolaAdmin.VIEWS.has(urlView as NavItem)) {
      this.currentView = urlView as NavItem;
    }

    this.currentTenantId = urlTenantId || localStorage.getItem('selectedTenantId');
    this.clientToExpandOnLoad = expandClient;
    // A settings record (Security, Keys & metadata) has no `id`, so `edit` stands on its own there.
    this.recordRoute = {
      id: recordId,
      edit: params.get('edit'),
      create: params.get('new') === '1',
      layout: params.get('layout') === 'page' ? 'page' : null,
      tab: params.get('tab'),
      params: this.tabParams(params),
    };
    this.routeParamKeys = new Set(Object.keys(this.recordRoute.params));
  }

  /** A tab's own parameters: every one that `admin-app` does not own, while a tab is selected. */
  private tabParams(params: URLSearchParams): Record<string, string> {
    if (!params.get('tab')) return {};
    return Object.fromEntries([...params.entries()].filter(([key]) => !RESERVED_ROUTE_PARAMS.has(key)));
  }

  private persistLocationState() {
    const url = new URL(window.location.href);
    url.searchParams.set('view', this.currentView);

    if (this.currentTenantId) {
      url.searchParams.set('tenant', this.currentTenantId);
    } else {
      url.searchParams.delete('tenant');
    }

    url.searchParams.delete('expandClient');
    url.searchParams.delete('expandEdge');

    const route = this.recordRoute;
    for (const [key, value] of [['id', route.id], ['edit', route.edit], ['new', route.create ? '1' : null], ['layout', route.layout], ['tab', route.tab]] as const) {
      if (value) url.searchParams.set(key, value);
      else url.searchParams.delete(key);
    }
    // A tab's own parameters are replaced as a set: the ones it had and no longer has leave the URL; others are not ours.
    for (const key of this.routeParamKeys) {
      if (!(key in route.params)) url.searchParams.delete(key);
    }
    this.routeParamKeys = new Set(Object.keys(route.params).filter(key => !RESERVED_ROUTE_PARAMS.has(key)));
    for (const key of this.routeParamKeys) url.searchParams.set(key, route.params[key]);

    window.history.replaceState({}, '', url);
  }

  private handleNavigateToEdge = (e: CustomEvent) => {
    const { edgeId } = e.detail;
    this.recordRoute = { ...EMPTY_RECORD_ROUTE, id: edgeId };
    this.currentView = 'edges';
  };

  /** A section sends the operator to another view (a role's banner to the sign-in settings), to
    * one record of it when `id` is given (a default role, a signing key, a tenant). */
  private handleNavigateView = (e: CustomEvent<{ view: NavItem; id?: string; tenantId?: string }>) => {
    // A record of another tenant (a partner named on the global Edges view) is opened in its own tenant.
    if (e.detail.tenantId && e.detail.tenantId !== this.currentTenantId) {
      this.currentTenantId = e.detail.tenantId;
      localStorage.setItem('selectedTenantId', e.detail.tenantId);
    }
    this.recordRoute = { ...EMPTY_RECORD_ROUTE, id: e.detail.id ?? null };
    // Clients still opens a record by its expand-on-load id; a client named by another section opens that way.
    if (e.detail.view === 'clients') this.clientToExpandOnLoad = e.detail.id ?? null;
    this.currentView = e.detail.view;
  };

  /** Renders the "no permission for this view" state.
    *
    * Carries a content-header purely so the drawer toggle is present: this
    * screen renders instead of a list component, so without it an admin whose
    * default view is denied would have no way to reach the menu and no way to
    * navigate anywhere else.
    */
  private renderAccessDenied() {
    return html`
      <content-header title="Access Denied"></content-header>
      <div style="display:flex;align-items:center;justify-content:center;min-height:40vh">
        <div style="text-align:center;color:var(--text-secondary)">
          <div style="font-size:3rem;margin-bottom:1rem">🔒</div>
          <p style="max-width:32rem;margin:0 auto">
            Please contact your system administrator to gain access.
          </p>
        </div>
      </div>
    `;
  }

  private renderView() {
    if (!this.hasPermission(this.currentView)) {
      return this.renderAccessDenied();
    }

    switch (this.currentView) {
      case 'clients':
        return html`<versola-clients-list .tenantId=${this.currentTenantId} .canManage=${this.canManage('clients')} .canManageSecrets=${this.canManageSecrets} .expandClientId=${this.clientToExpandOnLoad} @navigate-to-edge=${this.handleNavigateToEdge}></versola-clients-list>`;
      case 'scopes':
        return html`<versola-scopes-list .tenantId=${this.currentTenantId} .canManage=${this.canManage('scopes')} .route=${this.recordRoute}></versola-scopes-list>`;
      case 'permissions':
        return html`<versola-permissions-list .tenantId=${this.currentTenantId} .canManage=${this.canManage('permissions')} .route=${this.recordRoute}></versola-permissions-list>`;
      case 'resources':
        return html`<versola-resources-list .tenantId=${this.currentTenantId} .canManage=${this.canManage('resources')} .route=${this.recordRoute}></versola-resources-list>`;
      case 'partners':
        return html`<versola-partners-list .tenantId=${this.currentTenantId} .canManage=${this.canManage('partners')} .route=${this.recordRoute}></versola-partners-list>`;
      case 'roles':
        return html`<versola-roles-list .tenantId=${this.currentTenantId} .canManage=${this.canManage('roles')} .route=${this.recordRoute}></versola-roles-list>`;
      case 'tenants':
        return html`<versola-tenants-list .selectedTenantId=${this.currentTenantId} .canManage=${this.canManage('tenants')} .route=${this.recordRoute} @tenant-change=${this.handleTenantChange}></versola-tenants-list>`;
      case 'edges':
        return html`<versola-edges-list .tenantId=${this.currentTenantId} .canManage=${this.canManage('edges')} .route=${this.recordRoute}></versola-edges-list>`;
      case 'cells':
        return html`<versola-cells-list .canManage=${this.canManage('cells')} .canManageUsers=${this.canManage('users')} .canReadLimits=${this.adminPermissions.has('antifraud:read')} .canOperateLimits=${this.adminPermissions.has('antifraud:operate')} .route=${this.recordRoute}></versola-cells-list>`;
      case 'users':
        return html`<versola-users-list .tenantId=${this.currentTenantId} .canManage=${this.canManage('users')} .canChangeCredentials=${this.adminPermissions.has('users:credentials')} .canRevealPassword=${!this.isProd} .canReadAudit=${this.adminPermissions.has('audit:read')} .route=${this.recordRoute}></versola-users-list>`;
      case 'forms':
        return html`<versola-forms-list .tenantId=${this.currentTenantId} .canManage=${this.canManage('forms')} .route=${this.recordRoute}></versola-forms-list>`;
      case 'themes':
        return html`<versola-themes-list .tenantId=${this.currentTenantId} .canManage=${this.canManage('themes')} .route=${this.recordRoute}></versola-themes-list>`;
      case 'security':
        return html`<versola-security-settings .tenantId=${this.currentTenantId} .canManage=${this.canManage('security')} .route=${this.recordRoute}></versola-security-settings>`;
      case 'otp-templates':
        return html`<versola-otp-templates-list .tenantId=${this.currentTenantId} .canManage=${this.canManage('otp-templates')} .route=${this.recordRoute}></versola-otp-templates-list>`;
      case 'authorization-details':
        return html`<versola-authorization-details-list .tenantId=${this.currentTenantId} .canManage=${this.canManage('authorization-details')} .route=${this.recordRoute}></versola-authorization-details-list>`;
      case 'keys':
        return html`<versola-keys-metadata .canManage=${this.canManage('keys')} .route=${this.recordRoute}></versola-keys-metadata>`;
      case 'system-settings':
        return html`<versola-system-settings .canManage=${this.canManage('system-settings')} .route=${this.recordRoute}
          .canReadLocales=${this.adminPermissions.has('locales:read')} .canManageLocales=${this.adminPermissions.has('locales:manage')}></versola-system-settings>`;
      case 'delivery':
        return html`<versola-delivery-settings .canManage=${this.canManage('delivery')} .route=${this.recordRoute}></versola-delivery-settings>`;
      default:
        return html`<versola-clients-list .tenantId=${this.currentTenantId}></versola-clients-list>`;
    }
  }

  render() {
    // Until we know who the caller is, show only a neutral brand splash — no
    // navigation, no content, no permission verdict. An unauthenticated visitor
    // is on their way to the login page and should never glimpse the console.
    if (!this.permissionsLoaded) {
      return html`
        <div class="app-splash" role="status" aria-label="Loading">
          <versola-logo size="56"></versola-logo>
        </div>
      `;
    }

    return html`
      <div class="app-layout" @open-nav=${this.handleOpenNav} @close-nav=${this.handleCloseNav}
        @record-route=${this.handleRecordRoute} @navigate-view=${this.handleNavigateView}>
        <div
          class="nav-backdrop ${this.navOpen ? 'visible' : ''}"
          @click=${this.closeNav}
        ></div>

        <versola-navigation
          .activeItem=${this.currentView}
          .tenantId=${this.currentTenantId}
          .permissions=${this.adminPermissions}
          .allowedTenantIds=${this.allowedTenantIds}
          .open=${this.navOpen}
          .logoutUrl=${logoutUrl()}
          .accountSettingsUrl=${accountSettingsUrl()}
          @nav-change=${this.handleNavChange}
          @tenant-change=${this.handleTenantChange}
        ></versola-navigation>

        <main class="main-content" tabindex="-1">
          ${this.legacyNotice ? html`
            <div class="banner info" role="status">
              <div class="banner-text"><div class="banner-title">${statusIcon('info')}${this.legacyNotice}</div></div>
              <button type="button" class="btn btn-secondary btn-sm" @click=${() => { this.legacyNotice = null; }}>Dismiss</button>
            </div>` : ''}
          ${this.renderView()}
        </main>
      </div>
    `;
  }
}

declare global {
  interface HTMLElementTagNameMap {
    'versola-admin': VersolaAdmin;
  }
}

