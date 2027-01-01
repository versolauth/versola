import { describe, expect, it } from 'vitest';
import { isTemplateCss, materialPicture, templateOf } from './materials';

const look = (id: string) => ({ id, title: { en: id }, css: `@import "versola:base.css";\nbody{background:url("versola:${id}-desk-dark.avif")}` });
const looks = [look('marble'), look('gold')];

describe('ready-made looks', () => {
  it('are told by their CSS, and still by the pictures it names once it is edited', () => {
    expect(templateOf(`${looks[1].css}\n`, looks)?.id).toBe('gold');
    expect(isTemplateCss(`${looks[1].css}\n`, looks)).toBe(true);
    const edited = `${looks[1].css}\n.card{border-radius:0}`;
    expect(templateOf(edited, looks)?.id).toBe('gold');
    expect(isTemplateCss(edited, looks)).toBe(false);
  });

  it('are not claimed for a stylesheet of the operator\'s own', () => {
    for (const css of ['', 'body{color:red}', '@import "versola:base.css";body{}', 'a{background:url("versola:copper-desk-dark.avif")}']) {
      expect(templateOf(css, looks)).toBeUndefined();
      expect(isTemplateCss(css, looks)).toBe(false);
    }
  });

  it('have a picture for each scheme', () => {
    for (const id of ['cosmos', 'marble', 'gold', 'sapphire', 'silk', 'titanium', 'emerald'])
      for (const scheme of ['light', 'dark'] as const) expect(materialPicture(id, scheme), `${id} ${scheme}`).toBeTruthy();
    expect(materialPicture('copper', 'dark')).toBeUndefined();
  });
});
