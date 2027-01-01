import { expect, test, type Page } from '@playwright/test';
import { loadAdminApp } from './fixtures';

/**
 * The row menu of `versola-data-table` (seen through the Clients list): the WAI-ARIA menu button
 * pattern, driven from the keyboard, and the card mode below 720px that keeps the table's
 * semantics.
 */
const clientsPath = '/?view=clients&tenant=tenant-alpha';
const trigger = (page: Page) => page.getByRole('button', { name: 'Actions for alpha-web' });
const menu = (page: Page) => page.getByRole('menu', { name: 'Actions for alpha-web' });
const item = (page: Page, name: string | RegExp) => page.getByRole('menuitem', { name });

test('opens with the first item focused and moves with the arrows, Home and End, wrapping', async ({ page }) => {
  await loadAdminApp(page, { path: clientsPath });

  await trigger(page).focus();
  await expect(trigger(page)).toHaveAttribute('aria-expanded', 'false');
  await page.keyboard.press('Enter');
  await expect(menu(page)).toBeVisible();
  await expect(trigger(page)).toHaveAttribute('aria-expanded', 'true');
  await expect(item(page, 'Open')).toBeFocused();

  await page.keyboard.press('ArrowDown');
  await expect(item(page, 'Copy client ID')).toBeFocused();
  await page.keyboard.press('ArrowDown');
  await expect(item(page, 'Delete client alpha-web')).toBeFocused();
  await page.keyboard.press('ArrowDown');
  await expect(item(page, 'Open')).toBeFocused();
  await page.keyboard.press('ArrowUp');
  await expect(item(page, 'Delete client alpha-web')).toBeFocused();
  await page.keyboard.press('Home');
  await expect(item(page, 'Open')).toBeFocused();
  await page.keyboard.press('End');
  await expect(item(page, 'Delete client alpha-web')).toBeFocused();
});

test('Escape closes the menu and returns focus to the trigger; ArrowUp opens on the last item', async ({ page }) => {
  await loadAdminApp(page, { path: clientsPath });

  await trigger(page).focus();
  await page.keyboard.press('ArrowDown');
  await expect(item(page, 'Open')).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(menu(page)).toHaveCount(0);
  await expect(trigger(page)).toBeFocused();
  await expect(trigger(page)).toHaveAttribute('aria-expanded', 'false');

  await page.keyboard.press('ArrowUp');
  await expect(item(page, 'Delete client alpha-web')).toBeFocused();
});

test('Tab and a click outside close the menu without activating anything', async ({ page }) => {
  await loadAdminApp(page, { path: clientsPath });

  await trigger(page).click();
  await expect(item(page, 'Open')).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(menu(page)).toHaveCount(0);

  await trigger(page).click();
  await expect(menu(page)).toBeVisible();
  await page.getByRole('heading', { name: 'OAuth Clients', exact: true }).click();
  await expect(menu(page)).toHaveCount(0);
  await expect(page.locator('versola-clients-list .view-title')).toHaveCount(0);
});

test('Enter on an item activates it and closes the menu', async ({ page }) => {
  await loadAdminApp(page, { path: clientsPath });

  await trigger(page).focus();
  await page.keyboard.press('Enter');
  await expect(item(page, 'Open')).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(menu(page)).toHaveCount(0);
  await expect(page.locator('versola-clients-list .view-title')).toBeVisible();
});

test('below 720px the rows are cards that keep the table semantics and show the column labels', async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 900 });
  await loadAdminApp(page, { path: clientsPath });

  const table = page.getByRole('table');
  await expect(table).toBeVisible();
  await expect(table.getByRole('columnheader', { name: 'Authenticates with' })).toHaveCount(1);
  const row = table.getByRole('row').filter({ has: page.getByRole('button', { name: /^Open client (.* )?alpha-web$/ }) });
  await expect(row.getByRole('cell')).toHaveCount(5);
  const label = await row.getByRole('cell').nth(2).evaluate(cell => getComputedStyle(cell, '::before').content);
  expect(label).toBe('"Authenticates with"');
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
});

const withEdges = {
  edges: ['edge-almaty', 'edge-astana'].map(id => ({ id, hasOldKey: false, requireDpopNonce: true })),
};

/** What a hovered row paints: on itself, and on any of its cells. */
const painted = (page: Page) => page.locator('tbody tr').first().evaluate(row => {
  const paint = (node: Element) => {
    const style = getComputedStyle(node);
    return [style.backgroundColor === 'rgba(0, 0, 0, 0)' ? '' : style.backgroundColor, style.boxShadow === 'none' ? '' : style.boxShadow].join('');
  };
  return { row: paint(row), cells: [...row.children].map(paint).join('') };
});

for (const width of [1440, 1100, 375]) {
  test(`at ${width}px the light of a hovered row is the row's, never a box per cell`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await loadAdminApp(page, { path: '/?view=edges&tenant=tenant-alpha', state: withEdges });
    const row = page.locator('tbody tr').first();
    await row.hover({ position: { x: 24, y: 24 } });
    await expect.poll(async () => (await painted(page)).row).not.toBe('');
    expect((await painted(page)).cells).toBe('');
  });
}

test('a table of six columns fits a narrow window: the name, then the other cells three in a line under their labels', async ({ page }) => {
  await page.setViewportSize({ width: 1024, height: 900 });
  await loadAdminApp(page, { path: '/?view=edges&tenant=tenant-alpha', state: withEdges });
  const row = page.locator('tbody tr').first();
  await expect(row).toBeVisible();
  const boxes = await row.locator('td').evaluateAll(cells => cells.map(cell => cell.getBoundingClientRect()).map(({ top, left }) => ({ top: Math.round(top), left: Math.round(left) })));
  expect(boxes[1].top).toBe(boxes[3].top);
  expect(boxes[1].top).toBeGreaterThan(boxes[0].top);
  expect(boxes[4]).toEqual({ top: boxes[4].top, left: boxes[1].left });
  await expect(page.getByRole('columnheader', { name: 'Certificate' })).toBeAttached();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);
});

test('the corners of the card are cut to its radius, except while a row menu is open', async ({ page }) => {
  await loadAdminApp(page, { path: clientsPath });
  const card = page.locator('versola-data-table .table-card');
  await expect(card).toHaveCSS('overflow-x', 'clip');
  await trigger(page).click();
  await expect(menu(page)).toBeVisible();
  await expect(card).toHaveCSS('overflow-x', 'visible');
  await expect(card.locator('thead th').first()).toHaveCSS('border-top-left-radius', '19px');
});
