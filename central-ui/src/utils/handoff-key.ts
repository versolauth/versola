/**
 * The handoff key of a cell (versolauth/versola#557): the key the cell signs the sign-ins it hands to another cell with. Central makes it and
 * replaces it on a schedule; the operator replaces it when it may have leaked. The screen shows facts about the key, never the key.
 */
import type { CellHandoffKey } from '../types';

/** How long the cells take to learn of a change of keys: one `cells-refresh-interval` of `auth`, 15 seconds unless it was configured. */
export const KEY_PROPAGATION_TEXT = 'about 15 seconds';

/** The text of the row for a cell's key: when it began to sign, and when a replacement that is already published takes over. The times come
 *  from central: right after a replacement, before the screen has read them, there is none and the row says so instead of using this computer's clock. */
export function handoffKeyText(key: CellHandoffKey | null | undefined, format: (instant: string) => string): { since: string; next: string | null } | null {
  if (!key) return null;
  return {
    since: key.since ? `In use since ${format(key.since)}` : 'New key. The time it began to sign is shown when this page next reads central.',
    next: key.next ? `Replaced automatically at ${format(key.next)}` : null,
  };
}

/** What a cell with no key tells the operator: the consequence, not only the absence. */
export const NO_HANDOFF_KEY_TEXT = 'No key. This cell cannot sign a sign-in it hands over to another cell: that step is unavailable until the cell has a key.';

export type ReplaceKeyDialog = { title: string; messagePrefix: string; messageSuffix: string; confirmLabel: string };

/** The confirmation before the key is replaced: what happens, how long it takes to reach every cell, what it costs meanwhile, and when to use it. */
export function replaceKeyDialog(): ReplaceKeyDialog {
  return {
    title: 'Replace handoff key',
    messagePrefix: 'Replace the sign-in handoff key of cell ',
    messageSuffix: `? Central makes a new key and deletes the previous one now. Every cell has the change within ${KEY_PROPAGATION_TEXT} (one refresh interval of the cells, 15 seconds unless it was changed), and until then `
      + 'a sign-in handed over from this cell can fail, and so can one already in flight that was signed with the previous key: the person has to start it again. '
      + 'Use this when the key may have leaked; central also replaces the key on a schedule.',
    confirmLabel: 'Replace key',
  };
}

/** What the card says once central has made the new key. */
export function keyReplacedText(cellId: string): string {
  return `The handoff key of ${cellId} was replaced. Every cell has the change within ${KEY_PROPAGATION_TEXT}; until then a sign-in handed over from this cell can fail.`;
}

/** The hint under the button. */
export const REPLACE_KEY_HINT = `For a key that may have leaked. Every cell stops accepting the previous key within ${KEY_PROPAGATION_TEXT}.`;

/** The hint under the button of a cell that has no key. */
export const MAKE_KEY_HINT = `Makes the cell's key. Every cell has the change within ${KEY_PROPAGATION_TEXT}.`;
