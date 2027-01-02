import { expect, test, type Page } from '@playwright/test';
import { renderForm } from './form-harness';

// The tokens of the theming API change what the real login forms paint: the defaults are the look of the default theme, a
// single value moves both colour schemes, and a { light, dark } pair (written light-dark(a,b)) moves each its own way.
const credential = { step: { type: 'credential', primaryCredentials: ['email'] } };
// The otp form's secondary button is the passkey the page offers in place of the code.
const otp = { step: { type: 'otp', length: 6, resendAfter: 0, destination: 'u***@example.com', alternatives: ['passkey'] } };

const style = (page: Page, selector: string, property: string) =>
  page.locator(selector).first().evaluate((element, name) => getComputedStyle(element).getPropertyValue(name), property);
const rgb = (r: number, g: number, b: number) => `rgb(${r}, ${g}, ${b})`;

/** The contrast of an element's colour with what is painted at its left edge, read from a screenshot: backgrounds here are gradients. */
async function contrastOnScreen(page: Page, selector: string): Promise<number> {
  const target = page.locator(selector).first();
  await target.scrollIntoViewIfNeeded();
  const box = (await target.boundingBox())!;
  const inside = (await target.evaluate(el => el.matches('button, .btn'))) ? 8 : -4;
  const shot = await page.screenshot({ clip: { x: box.x + inside, y: box.y + box.height / 2, width: 2, height: 2 } });
  return target.evaluate(async (el, png) => {
    const canvas = new OffscreenCanvas(1, 1);
    const draw = canvas.getContext('2d', { willReadFrequently: true })!;
    const luminance = () => {
      const [r, g, b] = [...draw.getImageData(0, 0, 1, 1).data].map(v => (v / 255 <= 0.04045 ? v / 255 / 12.92 : ((v / 255 + 0.055) / 1.055) ** 2.4));
      return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    };
    const bytes = Uint8Array.from(atob(png), c => c.charCodeAt(0));
    draw.drawImage(await createImageBitmap(new Blob([bytes], { type: 'image/png' })), 0, 0);
    const behind = luminance();
    draw.fillStyle = getComputedStyle(el).color;
    draw.fillRect(0, 0, 1, 1);
    const [low, high] = [behind, luminance()].sort((a, b) => a - b);
    return (high + 0.05) / (low + 0.05);
  }, shot.toString('base64'));
}

test.describe('the defaults', () => {
  test('light: the main button is the brand, the card is 460px wide, a focused field takes the focus colour', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.emulateMedia({ colorScheme: 'light' });
    await renderForm(page, 'credential', credential);

    expect(await style(page, '.btn-primary', 'background-color')).toBe(rgb(15, 68, 80));
    expect(await style(page, '.btn-primary', 'color')).toBe(rgb(255, 255, 255));
    expect(await style(page, 'h1', 'font-weight')).toBe('500');
    expect(await style(page, '.container', 'width')).toBe('460px');
    expect(await style(page, '.container', 'padding-left')).toBe('40px');
    expect(await style(page, '.input-field', 'border-top-color')).toMatch(/^oklab\(0\.57/);
    await page.locator('.input-field').first().focus();
    // The border is transitioned, so it is read once it has settled.
    await expect.poll(() => style(page, '.input-field', 'border-top-color')).toBe(rgb(15, 68, 80));
  });

  test('dark: the main button is pearl with a trace of the brand on the dark card', async ({ page }) => {
    await page.emulateMedia({ colorScheme: 'dark' });
    await renderForm(page, 'credential', credential);

    expect(await style(page, '.btn-primary', 'background-color')).toMatch(/^oklab\(0\.91/);
    expect(await style(page, '.btn-primary', 'color')).toMatch(/^oklab\(0\.2/);
  });

  test('the secondary button and the card have a lit edge instead of a border line, and the button ink text', async ({ page }) => {
    await page.emulateMedia({ colorScheme: 'light' });
    await renderForm(page, 'otp', otp);

    await expect(page.locator('.btn-secondary').first()).toBeVisible();
    for (const selector of ['.btn-secondary', '.container']) {
      expect(await style(page, selector, 'border-top-color'), selector).toBe('rgba(0, 0, 0, 0)');
      expect(await style(page, selector, 'background-clip'), selector).toBe('padding-box, border-box');
    }
    expect(await style(page, '.btn-secondary', 'color')).toBe(await style(page, 'h1', 'color'));
  });
});

test.describe('a token override', () => {
  test('a single colour moves the main button in both schemes, and the hover follows it unless set', async ({ page }) => {
    for (const scheme of ['light', 'dark'] as const) {
      await page.emulateMedia({ colorScheme: scheme });
      await renderForm(page, 'credential', credential, { extraCss: ':root{--btn:#d9480f;--on-btn:#ffffff;}' });
      expect(await style(page, '.btn-primary', 'background-color'), scheme).toBe(rgb(217, 72, 15));
      expect(await style(page, '.btn-primary', 'color'), scheme).toBe(rgb(255, 255, 255));
      await page.locator('.btn-primary').first().hover();
      // 12% of the card mixed in: lighter than the fill in the light scheme, and not the default's.
      await expect.poll(() => style(page, '.btn-primary', 'background-color')).not.toBe(rgb(217, 72, 15));
      await page.unroute('**/__form__');
    }
  });

  test('--btn-hover sets the hover fill on its own', async ({ page }) => {
    await page.emulateMedia({ colorScheme: 'light' });
    await renderForm(page, 'credential', credential, { extraCss: ':root{--btn:#d9480f;--btn-hover:#7a2300;}' });
    await page.locator('.btn-primary').first().hover();
    await expect.poll(() => style(page, '.btn-primary', 'background-color')).toBe(rgb(122, 35, 0));
  });

  test('a light-dark pair gives each scheme its own colour', async ({ page }) => {
    const css = ':root{--btn:light-dark(#112233,#ddeeff);--on-btn:light-dark(#ffffff,#000000);}';
    await page.emulateMedia({ colorScheme: 'light' });
    await renderForm(page, 'credential', credential, { extraCss: css });
    expect(await style(page, '.btn-primary', 'background-color')).toBe(rgb(17, 34, 51));
    expect(await style(page, '.btn-primary', 'color')).toBe(rgb(255, 255, 255));
    await page.unroute('**/__form__');
    await page.emulateMedia({ colorScheme: 'dark' });
    await renderForm(page, 'credential', credential, { extraCss: css });
    expect(await style(page, '.btn-primary', 'background-color')).toBe(rgb(221, 238, 255));
    expect(await style(page, '.btn-primary', 'color')).toBe(rgb(0, 0, 0));
  });

  test('the card, the title, the fields and the secondary button follow their tokens', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.emulateMedia({ colorScheme: 'light' });
    await renderForm(page, 'credential', credential, {
      extraCss: ':root{--sheet:#fffbe6;--sheet-line:#c9a227;--card-w:520px;--card-pad:56px;--heading-weight:400;--field:#eef6ff;--field-focus:#0b5fff;--rf:4px;--shadow:none;--link:#0b5fff;}',
    });

    expect(await style(page, '.container', 'background-image')).toContain('linear-gradient(rgb(255, 251, 230), rgb(255, 251, 230))');
    expect(await style(page, '.container', 'border-top-color')).toBe(rgb(201, 162, 39));
    expect(await style(page, '.container', 'width')).toBe('520px');
    expect(await style(page, '.container', 'padding-left')).toBe('56px');
    expect(await style(page, '.container', 'box-shadow')).toBe('none');
    expect(await style(page, 'h1', 'font-weight')).toBe('400');
    expect(await style(page, '.input-field', 'background-color')).toBe(rgb(238, 246, 255));
    expect(await style(page, '.input-field', 'border-top-left-radius')).toBe('4px');
    await page.locator('.input-field').first().focus();
    await expect.poll(() => style(page, '.input-field', 'border-top-color')).toBe(rgb(11, 95, 255));
  });

  test('the secondary button tokens move its border and text', async ({ page }) => {
    await page.emulateMedia({ colorScheme: 'light' });
    await renderForm(page, 'otp', otp, { extraCss: ':root{--btn-secondary-line:#d9480f;--btn-secondary-ink:#7a2300;}' });
    expect(await style(page, '.btn-secondary', 'border-top-color')).toBe(rgb(217, 72, 15));
    expect(await style(page, '.btn-secondary', 'color')).toBe(rgb(122, 35, 0));
  });

  test('a phone has no card: the form lies on the page, unless the theme gives the card a colour', async ({ page }) => {
    await page.setViewportSize({ width: 375, height: 800 });
    await renderForm(page, 'credential', credential);
    expect(await style(page, '.container', 'background-color')).toBe('rgba(0, 0, 0, 0)');
    expect(await style(page, '.container', 'box-shadow')).toBe('none');
    await page.unroute('**/__form__');
    // What ThemeVariables.render writes for a theme that sets --sheet.
    await renderForm(page, 'credential', credential, { extraCss: ':root{--sheet:#fffbe6;--sheet-phone:var(--sheet);}' });
    expect(await style(page, '.container', 'background-color')).toBe(rgb(255, 251, 230));
  });

  // A card that is dark in the light scheme, with text chosen for it: readable before the forms lost their card on a phone.
  for (const width of [390, 1280]) {
    test(`a dark card in the light scheme keeps every text readable at ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 800 });
      await page.emulateMedia({ colorScheme: 'light' });
      await renderForm(page, 'otp', otp, {
        // The last declaration is what ThemeVariables.render and ThemeCss.page add for a theme that sets --sheet.
        extraCss: ':root{--sheet:#101418;--ink:#f5f5f5;--text-muted:#c0c0c0;--field:#1c2228;--btn:#ffffff;--on-btn:#101418;--sheet-phone:var(--sheet);--sheet-phone-gap:20px;}',
      });
      for (const selector of ['h1', '.btn-secondary', '.btn-primary', '.page-wordmark', '.scheme-trigger']) {
        expect(await contrastOnScreen(page, selector), selector).toBeGreaterThan(4.5);
      }
    });
  }

  test('on a phone the side padding is the smaller of the token and 22px', async ({ page }) => {
    await page.setViewportSize({ width: 375, height: 800 });
    await renderForm(page, 'credential', credential, { extraCss: ':root{--card-pad:56px;}' });
    expect(await style(page, '.container', 'padding-left')).toBe('22px');
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);
  });
});
