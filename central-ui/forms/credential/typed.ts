// What a person typed into the first step of a sign-in, kept in this tab only until the next page of the sign-in is drawn, so that a
// "temporarily unavailable" answer can give the address back instead of an empty field. Never the password, and nothing of it leaves
// the browser: the server does not send the address back in the page.

const KEY = 'versola.credential.typed';
const FIELDS = ['email', 'phone', 'login'] as const;

export type Typed = Partial<Record<(typeof FIELDS)[number], string>>;

/** Remembers the address fields of `form` as they are submitted. */
export function rememberTyped(form: HTMLFormElement): void {
  const typed: Typed = {};
  for (const name of FIELDS) {
    const field = form.elements.namedItem(name);
    if (field instanceof HTMLInputElement && field.value) typed[name] = field.value;
  }
  try {
    sessionStorage.setItem(KEY, JSON.stringify(typed));
  } catch (_) {
    // No storage (a private window that refuses it): the field is empty after a refusal, as it was before.
  }
}

/** What was remembered, once: it is gone after this, whatever the page then does with it. */
export function takeTyped(): Typed {
  try {
    const stored = sessionStorage.getItem(KEY);
    sessionStorage.removeItem(KEY);
    const parsed: unknown = stored ? JSON.parse(stored) : {};
    if (typeof parsed !== 'object' || parsed === null) return {};
    const typed: Typed = {};
    for (const name of FIELDS) {
      const value = (parsed as Record<string, unknown>)[name];
      if (typeof value === 'string') typed[name] = value;
    }
    return typed;
  } catch (_) {
    return {};
  }
}
