import { css } from 'lit';

/**
 * The shell both consoles share: the page behind the content, the sidebar's material and the plate under a page's title.
 * The pictures and gradients are tokens of index.html (`--page-fill`, `--sky`, `--deck`, `--rail-fill`, ...), so a theme
 * without a backdrop sets them to `none` and nothing here changes. Include each block after the component's own styles.
 */

/** `.app-layout` and `.main-content` of admin-app and partner-app. */
export const shellStyles = css`
  .app-layout {
    display: flex;
    min-height: 100vh;
    background: var(--page-fill);
    /* The title plate runs to the window's edge, past the content column. */
    overflow-x: clip;
  }

  .main-content {
    position: relative;
    isolation: isolate;
    display: flex;
    flex-direction: column;
    /* Takes the whole row before .app-layout::after gets any of it. */
    flex: 1000 1 0;
    box-sizing: border-box;
    min-width: 0; /* let children shrink instead of overflowing */
    min-height: 100vh;
    max-width: 1680px;
    padding: 2rem;
    padding-right: calc(2rem + var(--panel-inset, 0rem));
    transition: padding-right 0.15s ease;
  }

  .main-content > * {
    flex: none;
    min-width: 0;
  }

  /* The sky in the top right corner, faded out before the cards. */
  .main-content::before {
    content: '';
    position: absolute;
    z-index: -1;
    top: 0;
    left: 32%;
    width: max(68%, calc(100vw - 32%));
    max-width: 1700px;
    height: 470px;
    background: var(--sky) 40% 30% / 1700px auto no-repeat, var(--sky-stars) right top / 1700px 900px no-repeat;
    opacity: var(--sky-opacity);
    -webkit-mask: radial-gradient(ellipse 62% 78% at 82% 0, #000 18%, transparent 100%);
    mask: radial-gradient(ellipse 62% 78% at 82% 0, #000 18%, transparent 100%);
    pointer-events: none;
  }

  /* The plates in the space a short page leaves empty: a flex item, so it never lies under a card. */
  .main-content::after {
    content: '';
    flex: 1 1 0;
    min-height: 0;
    width: var(--deck-width);
    margin: 1.5rem -2rem -2rem;
    background: var(--deck);
    pointer-events: none;
  }

  /* And to the right of the content on a window wider than it. */
  .app-layout::after {
    content: '';
    flex: 1 1 0;
    min-width: 0;
    background: linear-gradient(var(--side-line), var(--side-line)) left / 1px 100% no-repeat, var(--side-deck);
    pointer-events: none;
  }

  @media (prefers-reduced-motion: reduce) {
    .main-content {
      transition: none;
    }
  }

  @media (max-width: 768px) {
    .main-content {
      min-height: 0;
      padding: 1rem;
    }

    .main-content::after,
    .app-layout::after {
      display: none;
    }
  }
`;

/** The item that is current, in the sidebar and in a settings rail: a raised plate with a lamp on its left. */
export const currentItemStyles = css`
  .nav-item.active,
  .nav-item.active:hover,
  .rail a[aria-current='true'],
  .rail a[aria-current='true']:hover {
    position: relative;
    background: var(--nav-active-fill);
    color: var(--text-primary);
    box-shadow: var(--nav-active-shadow);
  }

  .nav-item.active::before,
  .rail a[aria-current='true']::before {
    content: '';
    position: absolute;
    left: -7px;
    top: 22%;
    bottom: 22%;
    width: 3px;
    border-radius: 3px;
    background: var(--lamp);
    box-shadow: var(--lamp-glow);
  }

  /* A group label is the one place the console still sets in capitals. */
  .nav-section-title,
  .rail-heading {
    font-size: var(--text-xs);
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.14em;
    color: var(--text-muted);
  }
`;

/** The sidebar's panel: navigation and partner-navigation. */
export const railStyles = css`
  .nav-panel {
    display: flex;
    flex-direction: column;
    height: 100vh;
    position: sticky;
    top: 0;
    z-index: 1;
    background: var(--rail-fill), var(--sidebar-bg);
    box-shadow: var(--rail-edge);
  }

  .nav-panel > * {
    flex: none;
  }

  /* The brand and the tenant stay on top and the footer at the bottom; the
     list between them scrolls. Its scrollbar is always reserved and thin, so
     a list that does not fit is seen to continue (macOS overlay scrollbars
     hide until touched). */
  .nav-panel > .nav-scroll {
    flex: 1 1 auto;
    overflow-y: auto;
    min-height: 0;
    scrollbar-width: thin;
    scrollbar-gutter: stable;
    overscroll-behavior: contain;
  }

  /* A phone on its side leaves the list no room between the two: everything scrolls. */
  @media (max-height: 480px) {
    .nav-panel {
      overflow-y: auto;
    }

    .nav-panel > .nav-scroll {
      flex: none;
      overflow: visible;
    }
  }

  /* A seam, not a border: it fades out before the panel's edges. */
  .seam {
    position: relative;
  }

  .seam::after {
    content: '';
    position: absolute;
    left: 0;
    right: 0;
    bottom: 0;
    height: 1px;
    background: var(--seam);
    box-shadow: 0 1px 0 var(--seam-light);
  }

  .nav-footer {
    flex: none;
    padding: 0.5rem 1rem;
    border-top: 1px solid var(--nav-foot-line);
    box-shadow: inset 0 1px 0 var(--seam-light);
  }

  @media (max-width: 768px) {
    .nav-panel {
      position: static;
      height: 100%;
    }
  }
`;

/** The plate under a page's title: `.page-head` around the breadcrumb, the `h1` and the page's actions. */
export const pageHeadStyles = css`
  .page-head {
    position: relative;
    isolation: isolate;
    margin-bottom: var(--spacing-xl);
  }

  /* The head of an editor or a wizard: the drawer's button and the title, then what belongs on the right. */
  .form-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: var(--spacing-md);
  }

  .page-head::before {
    content: '';
    position: absolute;
    z-index: -2;
    top: -2rem;
    bottom: -1rem;
    left: -2rem;
    width: calc(100vw + 4rem);
    background: var(--header-plate);
    box-shadow: 0 1px 0 var(--header-groove), 0 2px 0 var(--header-groove-light);
    pointer-events: none;
  }

  .page-head h1 {
    margin: 0;
    font-size: var(--text-4xl);
    font-weight: 500;
    letter-spacing: -0.03em;
    color: var(--text-primary);
    min-width: 0;
    overflow-wrap: anywhere;
  }

  /* Keeps the words readable where the sky is behind them. */
  .page-head-text {
    min-width: 0;
    border-radius: 10px;
    background: var(--header-scrim);
    box-shadow: 0 0 22px 18px var(--header-scrim);
  }

  @media (max-width: 768px) {
    .page-head h1 {
      font-size: var(--text-3xl);
    }
  }
`;
