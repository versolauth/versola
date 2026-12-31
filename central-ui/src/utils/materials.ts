import type { ThemeOverrides, ThemePreset } from '../types';

/** The pictures of the ready-made themes: `<id>-light.avif` and `<id>-dark.avif`, a close-up of each material in each scheme. */
const PICTURES = import.meta.glob<string>('../assets/materials/*.avif', { eager: true, query: '?url', import: 'default' });

/** The picture of a ready-made theme in a scheme; `undefined` for one a newer central serves and this console has no picture of. */
export const materialPicture = (id: string, scheme: 'light' | 'dark'): string | undefined => PICTURES[`../assets/materials/${id}-${scheme}.avif`];

/** The overrides that apply on a base, as `ThemePresets.applicable` (util) has it: a ready-made theme keeps its own colours and
 *  page, so only the shape and the colour scheme are taken. */
export function applicableOverrides(base: ThemePreset | undefined, overrides: ThemeOverrides): ThemeOverrides {
  if (!base?.material) return overrides;
  const { shape, mode } = overrides;
  return { ...(shape !== undefined ? { shape } : {}), ...(mode !== undefined ? { mode } : {}) };
}
