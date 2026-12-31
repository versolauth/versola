import { describe, expect, it } from 'vitest';
import type { ThemePreset } from '../types';
import { applicableOverrides, materialPicture } from './materials';

const preset = (material?: boolean): ThemePreset => ({
  id: 'x', title: { en: 'X' }, tokens: { brand: '#155e75', shape: 'soft', surface: 'bold', mode: 'auto', background: 'glow' }, material,
});
const all = { brand: '#112233', shape: 'sharp', surface: 'soft', mode: 'dark', background: 'flat' } as const;

describe('ready-made themes', () => {
  it('take only the shape and the colour scheme of the overrides', () => {
    expect(applicableOverrides(preset(true), all)).toEqual({ shape: 'sharp', mode: 'dark' });
    expect(applicableOverrides(preset(true), { brand: '#112233' })).toEqual({});
  });

  it('a plain theme, one from a central without the flag and an unknown one take them all', () => {
    expect(applicableOverrides(preset(false), all)).toEqual(all);
    expect(applicableOverrides(preset(), all)).toEqual(all);
    expect(applicableOverrides(undefined, all)).toEqual(all);
  });

  it('have a picture in each scheme', () => {
    for (const id of ['marble', 'gold', 'sapphire', 'silk', 'titanium', 'emerald']) {
      expect(materialPicture(id, 'light'), id).toBeTruthy();
      expect(materialPicture(id, 'dark'), id).toBeTruthy();
    }
    expect(materialPicture('versola', 'light')).toBeUndefined();
  });
});
