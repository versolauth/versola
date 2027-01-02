import type { ThemeTemplate } from '../types';

/** The pictures of the ready-made looks: `<id>-light.avif` and `<id>-dark.avif`, a close-up of each material in each scheme. */
const PICTURES = import.meta.glob<string>('../assets/materials/*.avif', { eager: true, query: '?url', import: 'default' });

/** The picture of a ready-made look in a scheme; `undefined` for one a newer central serves and this console has no picture of. */
export const materialPicture = (id: string, scheme: 'light' | 'dark'): string | undefined => PICTURES[`../assets/materials/${id}-${scheme}.avif`];

/** The CSS is a ready-made look's, exactly as central serves it. */
export const isTemplateCss = (css: string, templates: ThemeTemplate[]): boolean => templates.some(template => template.css.trim() === css.trim());

/** The ready-made look a stylesheet was made from. A theme keeps no link to it, so it is told by the CSS: the same text, or, once
 *  it is edited, the look's pictures it still names (`versola:gold-desk-dark.avif`). */
export function templateOf(css: string, templates: ThemeTemplate[]): ThemeTemplate | undefined {
  const same = templates.find(template => template.css.trim() === css.trim());
  if (same) return same;
  const named = /versola:([a-z0-9]+)-/.exec(css)?.[1];
  return templates.find(template => template.id === named);
}
