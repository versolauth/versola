/** How a scroll the page starts itself should move: at once for a visitor who asked for less motion. */
export const scrollBehavior = (): ScrollBehavior =>
  typeof window.matchMedia === 'function' && window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth';
