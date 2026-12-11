/**
 * The handoff key of a cell (versolauth/versola#557): the key the cell signs the sign-ins it hands to another cell with. Central makes it and
 * replaces it by itself; the operator replaces it at once when it may have leaked. The screen shows facts about the key, never the key.
 */
import type { CellHandoffKey } from '../types';

/** The text of the row for a cell's key: when it began to sign, and when a replacement that is already published takes over. */
export function handoffKeyText(key: CellHandoffKey | null | undefined, format: (instant: string) => string): { since: string; next: string | null } | null {
  if (!key) return null;
  return {
    since: `In use since ${format(key.since)}`,
    next: key.next ? `Replaced automatically at ${format(key.next)}` : null,
  };
}

/** What a cell with no key tells the operator: the consequence, not only the absence. */
export const NO_HANDOFF_KEY_TEXT = 'No key. A sign-in handed over from this cell cannot be signed, so it fails.';

export type ReplaceKeyDialog = { title: string; messagePrefix: string; messageSuffix: string; confirmLabel: string };

/** The confirmation before the key is replaced: what happens now, what it costs, and when it is meant for. */
export function replaceKeyDialog(hasKey: boolean): ReplaceKeyDialog {
  if (!hasKey) {
    return {
      title: 'Create handoff key',
      messagePrefix: 'Create the sign-in handoff key of cell ',
      messageSuffix: '? The cell gets its first key now, and a sign-in can be handed over from it.',
      confirmLabel: 'Create key',
    };
  }
  return {
    title: 'Replace handoff key',
    messagePrefix: 'Replace the sign-in handoff key of cell ',
    messageSuffix: '? The cell gets a new key now and the previous one stops being accepted at once: a sign-in handed over from this cell in the last minute fails, and the person has to start it again. '
      + 'Use this when the key may have leaked; it is replaced automatically every 30 days anyway.',
    confirmLabel: 'Replace key',
  };
}
