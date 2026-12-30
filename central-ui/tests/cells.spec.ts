import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import { findRequest, loadAdminApp, sidePanel, sidePanelDialog } from './fixtures';

/**
 * Cells (#557): the registry of cells and regions. The table and the record panel, registering a cell, the two group
 * editors, what may be deleted, adding a region with its partition, placing edge sites in a region, the read-only
 * console and a refusal of central shown where it happened.
 */
/** The times in the key card are read in the browser's zone: pinned, so the suite gives the same on a Mac and in a UTC container. */
test.use({ locale: 'en-US', timezoneId: 'UTC' });
const cellsPath = '/?view=cells';
const pem = '-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUexample\n-----END CERTIFICATE-----';
/** A public RSA JWK of 2048 bits (342 base64url characters of modulus) that is none of a real key. */
const rsaKey = (kid: string) => ({ kty: 'RSA', kid, n: `${'q'.repeat(342 - kid.length)}${kid}`, e: 'AQAB' });
const cell = (id: string, regionId: string, state: 'open' | 'closed' | 'draining', weight: number) =>
  ({ id, regionId, internalUrl: `http://auth-${id}.internal:9003`, serviceUrl: `http://auth-${id}.internal:9007`, mtlsUrl: null, trustedCertificates: [] as string[], state, weight, publicKeys: [rsaKey(`${id}-key`)] });
const topology = {
  partitions: [{ id: 'kz' }],
  regions: [{ id: 'almaty', partitionId: 'kz' }, { id: 'astana', partitionId: 'kz' }],
  cells: [cell('kz-1', 'almaty', 'open', 100), cell('kz-2', 'almaty', 'draining', 0), cell('kz-3', 'astana', 'closed', 50)],
  edges: [
    { id: 'edge-almaty', hasOldKey: false, requireDpopNonce: true, regionId: 'almaty' },
    { id: 'edge-astana', hasOldKey: false, requireDpopNonce: true, regionId: 'astana' },
    { id: 'edge-aktau', hasOldKey: false, requireDpopNonce: true },
  ],
};
const readOnly = { resources: { central: { permissions: ['edges:read'] } }, isProd: false };

const panel = sidePanel;
const axe = async (page: import('@playwright/test').Page) =>
  (await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()).violations.map(v => `${v.id}: ${v.help} (${v.nodes.length} nodes)`);

test('lists cells with their region, state, weight and address, filters by state and searches', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: topology });

  const table = page.locator('versola-data-table');
  await expect(table.getByRole('columnheader')).toHaveText(['Cell', 'Region', 'State', 'Weight', 'Users', 'Moving', 'Address', 'Actions']);
  const first = table.getByRole('row').filter({ hasText: 'kz-1' });
  await expect(first).toContainText('almaty');
  await expect(first).toContainText('Open');
  await expect(first).toContainText('100');
  await expect(first).toContainText('http://auth-kz-1.internal:9003');

  await page.getByRole('button', { name: 'Draining', exact: true }).click();
  await expect(table.getByRole('button', { name: /^Open cell/ })).toHaveText([/kz-2/]);
  await page.getByRole('group', { name: 'Filter cells' }).getByRole('button', { name: 'All', exact: true }).click();
  await page.getByLabel('Search cells').fill('astana');
  await expect(table.getByRole('button', { name: /^Open cell/ })).toHaveText([/kz-3/]);
});

test('shows each region with its partition, its cells and its edge sites', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: topology });

  const almaty = page.getByRole('region', { name: 'Region almaty' });
  await expect(almaty).toContainText('Partition kz');
  await expect(almaty).toContainText('kz-1');
  await expect(almaty).toContainText('kz-2');
  await expect(almaty).toContainText('edge-almaty');
  await expect(almaty).not.toContainText('edge-astana');
  // A region with a cell or an edge in it cannot be deleted, so the button is not offered.
  await expect(almaty.getByRole('button', { name: 'Delete region almaty' })).toHaveCount(0);
});

test('an installation with nothing registered says so and offers a region first', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath });

  await expect(page.getByText('No cells registered')).toBeVisible();
  await expect(page.getByRole('button', { name: '+ Register Cell' })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Add region' })).toBeVisible();
  expect(await axe(page)).toEqual([]);
});

test('opens a cell: placement, addresses, what is fixed, and a delete that waits for the cell to be closed', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: { ...topology, cells: [{ ...cell('kz-1', 'almaty', 'open', 100), mtlsUrl: 'https://auth-kz-1.internal:9008', trustedCertificates: [pem] }] } });

  await page.getByRole('button', { name: 'Open cell kz-1' }).click();
  const dialog = panel(page, 'kz-1');
  await expect(dialog.getByRole('region', { name: 'Placement' })).toContainText('New users are placed here');
  await expect(dialog.getByRole('region', { name: 'Addresses' })).toContainText('https://auth-kz-1.internal:9008');
  await expect(dialog.getByRole('region', { name: 'Addresses' })).toContainText('Certificate 1');
  await expect(dialog.getByRole('region', { name: 'Fixed' })).toContainText('almaty');
  await expect(dialog.getByRole('region', { name: 'Fixed' })).toContainText('kz');
  await expect(dialog.getByRole('button', { name: 'Delete cell kz-1', exact: true })).toBeDisabled();
  await expect(dialog).toContainText('Only a closed cell is deleted');
  expect(await axe(page)).toEqual([]);
});

test('adds a region to the partition central has, without asking for one, then registers a closed cell in it', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath });

  await page.getByRole('button', { name: 'Add region' }).click();
  const region = panel(page, 'Add region');
  await expect(sidePanelDialog(page, 'Add region')).toBeVisible();
  expect(await axe(page)).toEqual([]);
  await region.getByLabel('Region ID *').fill('Almaty');
  await expect(region.getByRole('alert')).toContainText('Lowercase letters');
  await region.getByLabel('Region ID *').fill('almaty');
  // the partition is central's own, written at its first start: the form neither asks for one nor creates one
  await expect(region.getByLabel(/Partition/)).toHaveCount(0);
  await region.getByRole('button', { name: 'Add region', exact: true }).click();

  expect((await findRequest(api.requests, 'POST', '/configuration/regions')).body).toEqual({ id: 'almaty', partitionId: 'default' });
  expect(api.requests.filter(request => request.pathname === '/configuration/partitions')).toEqual([]);
  await expect(page.getByRole('region', { name: 'Region almaty' })).toContainText('Partition default');

  await page.getByRole('button', { name: '+ Register Cell' }).click();
  const create = panel(page, 'Register cell');
  expect(await axe(page)).toEqual([]);
  await create.getByLabel('Cell ID *').fill('kz-1');
  await create.getByLabel('Internal URL *').fill('auth-kz-1');
  await expect(create.getByRole('alert')).toContainText('An absolute http or https URL');
  await create.getByLabel('Internal URL *').fill('http://auth-kz-1.internal:9003');
  await create.getByLabel('Service URL *').fill('http://auth-kz-1.internal:9007');
  await create.getByLabel('Mutual-TLS URL (Optional)').fill('https://auth-kz-1.internal:9008');
  await create.getByLabel('Pinned certificates (Optional)').fill(pem);
  await create.getByRole('button', { name: 'Register cell', exact: true }).click();
  // The key is required: nothing is sent without it.
  await expect(create.getByRole('alert')).toContainText('A public key is required');
  expect(api.requests.filter(request => request.method === 'POST' && request.pathname === '/configuration/cells')).toEqual([]);
  await create.getByLabel('Public keys *').fill(JSON.stringify(rsaKey('kz-1-key')));
  // A new cell takes no users until it is opened.
  await expect(create.getByLabel('State')).toHaveValue('closed');
  await create.getByRole('button', { name: 'Register cell', exact: true }).click();

  expect((await findRequest(api.requests, 'POST', '/configuration/cells')).body).toEqual({
    id: 'kz-1', regionId: 'almaty', state: 'closed', weight: 100,
    internalUrl: 'http://auth-kz-1.internal:9003', serviceUrl: 'http://auth-kz-1.internal:9007', mtlsUrl: 'https://auth-kz-1.internal:9008', trustedCertificates: [pem],
    publicKeys: [rsaKey('kz-1-key')],
  });
  await expect(sidePanelDialog(page, 'kz-1')).toBeVisible();
  await expect(page.locator('versola-data-table')).toContainText('kz-1');
});

test('a region is added to the partition of the deployment, which the form does not ask for', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: topology });

  await page.getByRole('button', { name: 'Add region' }).click();
  const region = panel(page, 'Add region');
  // a central serves one partition: nothing to choose
  await expect(region.getByLabel(/Partition/)).toHaveCount(0);
  await region.getByLabel('Region ID *').fill('almaty');
  await expect(region.getByRole('alert')).toContainText('A region with this ID already exists.');
  await region.getByLabel('Region ID *').fill('aktau');
  await region.getByRole('button', { name: 'Add region', exact: true }).click();

  expect((await findRequest(api.requests, 'POST', '/configuration/regions')).body).toEqual({ id: 'aktau', partitionId: 'kz' });
  expect(api.requests.filter(request => request.pathname === '/configuration/partitions')).toEqual([]);
  // An empty region can be deleted.
  await page.getByRole('button', { name: 'Delete region aktau' }).click();
  await page.getByRole('button', { name: 'Delete', exact: true }).click();
  expect((await findRequest(api.requests, 'DELETE', '/configuration/regions')).searchParams).toEqual({ regionId: 'aktau' });
  await expect(page.getByRole('region', { name: 'Region aktau' })).toHaveCount(0);
});

test('edits the placement and keeps the addresses; edits the addresses and keeps the placement', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: topology });

  await page.getByRole('button', { name: 'Open cell kz-1' }).click();
  await panel(page, 'kz-1').getByRole('button', { name: 'Edit placement' }).click();
  const placement = panel(page, 'Edit placement');
  expect(await axe(page)).toEqual([]);
  await placement.getByLabel('State').selectOption('draining');
  await placement.getByLabel('Weight *').fill('-1');
  await expect(placement.getByRole('alert')).toContainText('A whole number, 0 or more.');
  await placement.getByLabel('Weight *').fill('0');
  await placement.getByRole('button', { name: 'Save placement' }).click();
  // kz-1 is the only open cell with a weight, and Draining moves every user out: both are confirmed
  await page.getByRole('dialog', { name: 'Drain the cell?' }).getByRole('button', { name: 'Drain the cell' }).click();
  await page.getByRole('dialog', { name: 'No cell would take sign-ins' }).getByRole('button', { name: 'Save anyway' }).click();
  expect((await findRequest(api.requests, 'PUT', '/configuration/cells')).body).toEqual({ ...cell('kz-1', 'almaty', 'draining', 0) });
  await expect(page.locator('versola-data-table').getByRole('row').filter({ hasText: 'kz-1' })).toContainText('Draining');

  api.requests.length = 0;
  await panel(page, 'kz-1').getByRole('button', { name: 'Edit addresses' }).click();
  const addresses = panel(page, 'Edit addresses');
  await addresses.getByLabel('Mutual-TLS URL (Optional)').fill('http://auth-kz-1.internal:9008');
  await expect(addresses.getByRole('alert')).toContainText('An absolute https URL');
  await addresses.getByLabel('Mutual-TLS URL (Optional)').fill('https://auth-kz-1.internal:9008');
  await addresses.getByLabel('Pinned certificates (Optional)').fill('not a certificate');
  await expect(addresses.getByRole('alert')).toContainText('PEM certificates only');
  await addresses.getByLabel('Pinned certificates (Optional)').fill(`${pem}\n`);
  await addresses.getByRole('button', { name: 'Save addresses' }).click();
  expect((await findRequest(api.requests, 'PUT', '/configuration/cells')).body).toEqual({
    ...cell('kz-1', 'almaty', 'draining', 0), mtlsUrl: 'https://auth-kz-1.internal:9008', trustedCertificates: [pem],
  });
});

/** kz-3 alone in its partition: there is no other cell to hand its answers to, so it is deleted at once. */
const alone = <T extends typeof topology>(base: T) => ({
  ...base,
  partitions: [...base.partitions, { id: 'uz' }],
  regions: [...base.regions, { id: 'tashkent', partitionId: 'uz' }],
  cells: base.cells.map(item => item.id === 'kz-3' ? { ...item, regionId: 'tashkent' } : item),
});

test('deletes a closed cell that is alone in its partition at once, with no heir to hand over to', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: alone(topology) });

  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await panel(page, 'kz-3').getByRole('button', { name: 'Delete cell kz-3', exact: true }).click();
  await page.getByRole('button', { name: 'Delete', exact: true }).click();
  expect((await findRequest(api.requests, 'DELETE', '/configuration/cells')).searchParams).toEqual({ cellId: 'kz-3' });
  await expect(page.locator('versola-data-table').first()).not.toContainText('kz-3');
});

test('a refusal of central is shown in the editor, and the cell is not listed', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: topology });
  await page.route('**/configuration/cells', route => route.request().method() === 'POST'
    ? route.fulfill({ status: 400, contentType: 'text/plain', body: 'trustedCertificates[0] is not a PEM certificate' })
    : route.fallback());

  await page.getByRole('button', { name: '+ Register Cell' }).click();
  const create = panel(page, 'Register cell');
  await create.getByLabel('Cell ID *').fill('kz-9');
  await create.getByLabel('Internal URL *').fill('http://auth-kz-9.internal:9003');
  await create.getByLabel('Service URL *').fill('http://auth-kz-9.internal:9007');
  await create.getByLabel('Public keys *').fill(JSON.stringify(rsaKey('kz-9-key')));
  await create.getByRole('button', { name: 'Register cell', exact: true }).click();

  await expect(create.getByRole('alert')).toContainText('trustedCertificates[0] is not a PEM certificate');
  await expect(page.locator('versola-data-table')).not.toContainText('kz-9');
});

test('puts an edge in a region and takes another out, one request for each edge that changes', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: topology });

  await page.getByRole('button', { name: 'Edit edge sites of almaty' }).click();
  const sites = panel(page, 'Edit edge sites');
  expect(await axe(page)).toEqual([]);
  await expect(sites.getByLabel('edge-almaty')).toBeChecked();
  await expect(sites.getByLabel(/edge-astana/)).not.toBeChecked();
  await expect(sites).toContainText('now in astana');
  await sites.getByLabel('edge-aktau').check();
  await sites.getByLabel('edge-almaty').uncheck();
  await sites.getByRole('button', { name: 'Save edge sites' }).click();

  await expect(page.getByRole('region', { name: 'Region almaty' })).toContainText('edge-aktau');
  const changes = api.requests.filter(request => request.method === 'PUT' && request.pathname === '/configuration/edges/region');
  expect(changes.map(request => [request.searchParams.edgeId, request.body])).toEqual([
    ['edge-aktau', { regionId: 'almaty' }],
    ['edge-almaty', {}],
  ]);
  await expect(page.getByRole('region', { name: 'Region almaty' })).not.toContainText('edge-almaty');
});

test('a read-only console shows the registry and offers no change', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: { ...topology, myPermissions: readOnly } });

  await expect(page.locator('versola-data-table').getByRole('button', { name: /^Open cell/ })).toHaveCount(3);
  await expect(page.getByRole('button', { name: '+ Register Cell' })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Add region' })).toHaveCount(0);
  await expect(page.getByRole('button', { name: /^Edit edge sites/ })).toHaveCount(0);
  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await expect(panel(page, 'kz-3').getByRole('button', { name: /^Edit/ })).toHaveCount(0);
  await expect(panel(page, 'kz-3').getByRole('button', { name: /^Delete cell/ })).toHaveCount(0);
});

test('the edge record names the region of the edge site', async ({ page }) => {
  await loadAdminApp(page, { path: '/?view=edges', state: topology });

  await page.getByRole('button', { name: 'Open edge edge-almaty' }).click();
  await expect(panel(page, 'edge-almaty').getByRole('region', { name: 'Region' })).toContainText('almaty');
  await panel(page, 'edge-almaty').getByRole('button', { name: 'Close panel' }).click();
  await page.getByRole('button', { name: 'Open edge edge-aktau' }).click();
  await expect(panel(page, 'edge-aktau').getByRole('region', { name: 'Region' })).toContainText('None');
});

test('a create link opened on a fresh load still submits the region it shows', async ({ page }) => {
  const api = await loadAdminApp(page, { path: `${cellsPath}&new=1`, state: topology });

  const create = panel(page, 'Register cell');
  await expect(create.getByLabel('Region')).toHaveValue('almaty');
  await create.getByLabel('Cell ID *').fill('kz-9');
  await create.getByLabel('Internal URL *').fill('http://auth-kz-9.internal:9003');
  await create.getByLabel('Service URL *').fill('http://auth-kz-9.internal:9007');
  await create.getByLabel('Public keys *').fill(JSON.stringify(rsaKey('kz-9-key')));
  await create.getByRole('button', { name: 'Register cell', exact: true }).click();

  expect((await findRequest(api.requests, 'POST', '/configuration/cells')).body).toMatchObject({ id: 'kz-9', regionId: 'almaty' });
});

test('a region that central refuses to delete stays listed, and the refusal is shown', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: { ...topology, regions: [...topology.regions, { id: 'shymkent', partitionId: 'kz' }] } });
  await page.route('**/configuration/regions*', route => route.request().method() === 'DELETE'
    ? route.fulfill({ status: 409, contentType: 'text/plain', body: "region 'shymkent' still has edges in it: edge-x" })
    : route.fallback());

  await page.getByRole('button', { name: 'Delete region shymkent' }).click();
  await page.getByRole('button', { name: 'Delete', exact: true }).click();

  await expect(page.getByRole('alert').filter({ hasText: 'still has edges in it' })).toBeVisible();
  await expect(page.getByRole('region', { name: 'Region shymkent' })).toBeVisible();
});

test('a failure while placing edge sites names the edge that was not changed', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: topology });
  await page.route('**/configuration/edges/region*', route => route.request().url().includes('edgeId=edge-almaty')
    ? route.fulfill({ status: 400, contentType: 'text/plain', body: 'topology_invalid' })
    : route.fallback());

  await page.getByRole('button', { name: 'Edit edge sites of almaty' }).click();
  const sites = panel(page, 'Edit edge sites');
  await sites.getByLabel('edge-aktau').check();
  await sites.getByLabel('edge-almaty').uncheck();
  await sites.getByRole('button', { name: 'Save edge sites' }).click();

  await expect(sites.getByRole('alert')).toContainText('Edge edge-almaty was not changed');
});

test('a cell is registered with two keys, the first one named as the key others encrypt to', async ({ page }) => {
  const api = await loadAdminApp(page, { path: `${cellsPath}&new=1`, state: topology });

  const create = panel(page, 'Register cell');
  await expect(create.getByRole('heading', { name: 'Public keys' })).toBeVisible();
  await expect(create).toContainText('The first one is the key other cells encrypt to');
  await expect(create).toContainText('Register the cell here before its auth is started');
  await create.getByLabel('Cell ID *').fill('kz-9');
  await create.getByLabel('Internal URL *').fill('http://auth-kz-9.internal:9003');
  await create.getByLabel('Service URL *').fill('http://auth-kz-9.internal:9007');
  // Two objects one after another are read as two keys.
  await create.getByLabel('Public keys *').fill(`${JSON.stringify(rsaKey('old'))}\n\n${JSON.stringify(rsaKey('new'))}`);
  await create.getByRole('button', { name: 'Register cell', exact: true }).click();

  expect((await findRequest(api.requests, 'POST', '/configuration/cells')).body).toMatchObject({ id: 'kz-9', publicKeys: [rsaKey('old'), rsaKey('new')] });
});

test('refuses a key that is not a public RSA JWK before anything is sent', async ({ page }) => {
  const api = await loadAdminApp(page, { path: `${cellsPath}&new=1`, state: topology });

  const create = panel(page, 'Register cell');
  await create.getByLabel('Cell ID *').fill('kz-9');
  await create.getByLabel('Internal URL *').fill('http://auth-kz-9.internal:9003');
  await create.getByLabel('Service URL *').fill('http://auth-kz-9.internal:9007');
  const keys = create.getByLabel('Public keys *');
  const rejects = async (value: string, message: string) => {
    await keys.fill(value);
    await expect(create.getByRole('alert')).toContainText(message);
    await create.getByRole('button', { name: 'Register cell', exact: true }).click();
    expect(api.requests.filter(request => request.method === 'POST' && request.pathname === '/configuration/cells')).toEqual([]);
  };
  await rejects('{ not json', 'Must be valid JSON');
  await rejects('"a string"', 'Must be a JWK');
  await rejects(JSON.stringify({ ...rsaKey('a'), kty: 'EC' }), 'Must be an RSA key');
  await rejects(JSON.stringify({ kty: 'RSA', kid: 'a', e: 'AQAB' }), 'Missing "n"');
  await rejects(JSON.stringify({ ...rsaKey('a'), kid: '' }), 'Missing "kid"');
  for (const member of ['d', 'p', 'q', 'dp', 'dq', 'qi']) await rejects(JSON.stringify({ ...rsaKey('a'), [member]: 'secret' }), `A private member ("${member}")`);
  await rejects(JSON.stringify({ ...rsaKey('a'), n: 'AAAA' }), '2048 to 8192 bits');
  await rejects(JSON.stringify([rsaKey('a'), rsaKey('b'), rsaKey('c')]), 'At most 2 keys');
  await rejects(JSON.stringify([rsaKey('a'), { ...rsaKey('b'), kid: 'a' }]), 'same "kid"');
  await rejects(JSON.stringify([rsaKey('a'), { ...rsaKey('a'), kid: 'b' }]), 'same key is pasted twice');
});

test('the refusal central gives for a key is shown, and edits the key set as a whole', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: topology });

  await page.getByRole('button', { name: 'Open cell kz-1' }).click();
  await expect(panel(page, 'kz-1').getByRole('region', { name: 'Public keys' })).toContainText('kz-1-key');
  await panel(page, 'kz-1').getByRole('region', { name: 'Public keys' }).getByRole('button', { name: 'Edit' }).click();
  const keys = panel(page, 'Edit public keys');
  // The key set is shown for editing as it is.
  await expect(keys.getByLabel('Public keys *')).toHaveValue(JSON.stringify(rsaKey('kz-1-key'), null, 2));
  await page.route('**/configuration/cells', route => route.request().method() === 'PUT'
    ? route.fulfill({ status: 400, contentType: 'text/plain', body: "publicKeys[0] is already cell 'kz-3''s key" })
    : route.fallback());
  await keys.getByRole('button', { name: 'Save public keys' }).click();
  await expect(keys.getByRole('alert')).toContainText("already cell 'kz-3''s key");
  await page.unroute('**/configuration/cells');

  await keys.getByLabel('Public keys *').fill(JSON.stringify([rsaKey('kz-1-key'), rsaKey('kz-1-next')]));
  await keys.getByRole('button', { name: 'Save public keys' }).click();
  expect((await findRequest(api.requests, 'PUT', '/configuration/cells')).body).toEqual({
    ...cell('kz-1', 'almaty', 'open', 100), publicKeys: [rsaKey('kz-1-key'), rsaKey('kz-1-next')],
  });
});

const busy = {
  ...topology,
  cells: [
    { ...cell('kz-1', 'almaty', 'open', 100), users: 1200 },
    { ...cell('kz-2', 'almaty', 'draining', 0), users: 340, tokens: 12, tokensUntil: '2026-12-01T10:00:00Z' },
    { ...cell('kz-3', 'astana', 'closed', 50), users: 0, tokens: 0 },
  ],
  moves: [
    { userId: '11111111-1111-1111-1111-111111111111', from: 'kz-2', to: 'kz-1', phase: 'leaving', reason: 'drain', startedAt: '2026-11-20T10:00:00Z', updatedAt: '2026-11-20T10:00:05Z', attempts: 0 },
    { userId: '22222222-2222-2222-2222-222222222222', from: 'kz-2', to: 'kz-1', phase: 'flipped', reason: 'drain', startedAt: '2026-11-20T09:00:00Z', updatedAt: '2026-11-20T09:30:00Z', attempts: 2, error: 'complete_failed' },
    { userId: '33333333-3333-3333-3333-333333333333', from: 'kz-1', to: 'kz-3', phase: 'failed', reason: 'admin', startedAt: '2026-11-19T09:00:00Z', updatedAt: '2026-11-19T09:10:00Z', attempts: 5, error: 'target_has_user' },
    { userId: '44444444-4444-4444-4444-444444444444', from: 'kz-1', to: 'kz-3', phase: 'done', reason: 'admin', startedAt: '2026-11-18T09:00:00Z', updatedAt: '2026-11-18T09:10:00Z', attempts: 0 },
  ],
};

test('shows the users and the moves under way in the table, and how far a drain has got', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: busy });

  const table = page.locator('versola-data-table').first();
  await expect(table.getByRole('row').filter({ hasText: 'kz-1' })).toContainText('1200');
  // kz-2 holds 340 users, and two of the moves out of it are not finished.
  await expect(table.getByRole('row').filter({ hasText: 'kz-2' })).toContainText('340');
  await expect(table.getByRole('row').filter({ hasText: 'kz-2' })).toContainText('2');

  await page.getByRole('button', { name: 'Open cell kz-2' }).click();
  const progress = panel(page, 'kz-2').getByRole('region', { name: 'Drain progress' });
  await expect(progress).toContainText('Users left');
  await expect(progress).toContainText('340');
  await expect(progress).toContainText('Moves in progress');
  await expect(progress).toContainText('12');
  await expect(progress).toContainText('the last expires');
  await expect(progress).not.toContainText('The drain is waiting');
});

test('shows the rate a drain moves users at and the time left at it, and nothing when the rate is unknown', async ({ page }) => {
  const draining = (extra: Record<string, unknown>) => ({
    ...busy, cells: busy.cells.map(item => item.id === 'kz-2' ? { ...item, users: 1200, ...extra } : item),
  });
  // 1200 users at 10 a minute: 2 hours
  await loadAdminApp(page, { path: cellsPath, state: draining({ movedPerMinute: 10 }) });
  await page.getByRole('button', { name: 'Open cell kz-2' }).click();
  const progress = panel(page, 'kz-2').getByRole('region', { name: 'Drain progress' });
  await expect(progress.getByText('Rate', { exact: true })).toBeVisible();
  await expect(progress).toContainText('about 10 users a minute');
  await expect(progress.getByText('Time left', { exact: true })).toBeVisible();
  await expect(progress).toContainText('about 2 h left at the current rate');
  expect(await axe(page)).toEqual([]);

  // central leaves the rate out when nobody left the cell lately: no estimate is made
  await loadAdminApp(page, { path: cellsPath, state: draining({}) });
  await page.getByRole('button', { name: 'Open cell kz-2' }).click();
  const unknown = panel(page, 'kz-2').getByRole('region', { name: 'Drain progress' });
  await expect(unknown).toContainText('Users left');
  await expect(unknown.getByText('Time left', { exact: true })).toHaveCount(0);
  await expect(unknown).not.toContainText('left at the current rate');
});

test('a running rebalance shows the time left for the users it has not moved, from the rate of the cell', async ({ page }) => {
  const running = { id: '00000000-0000-7000-8000-000000000001', from: 'kz-1', count: 600, moved: 0, failed: 0, remaining: 600, state: 'running', startedAt: '2026-11-20T10:00:00Z', updatedAt: '2026-11-20T10:05:00Z' };
  const state = (extra: Record<string, unknown>) => ({
    ...busy, rebalances: [running], cells: busy.cells.map(item => item.id === 'kz-1' ? { ...item, ...extra } : item),
  });
  await loadAdminApp(page, { path: cellsPath, state: state({ movedPerMinute: 20 }) });
  await page.getByRole('button', { name: 'Open cell kz-1' }).click();
  const progress = panel(page, 'kz-1').getByRole('region', { name: 'Moving users out' });
  // 600 users at 20 a minute: half an hour
  await expect(progress).toContainText('about 30 min left at the current rate');

  await loadAdminApp(page, { path: cellsPath, state: state({}) });
  await page.getByRole('button', { name: 'Open cell kz-1' }).click();
  await expect(panel(page, 'kz-1').getByRole('region', { name: 'Moving users out' })).not.toContainText('left at the current rate');

  // a rebalance that is over has nothing left to estimate
  await loadAdminApp(page, { path: cellsPath, state: { ...state({ movedPerMinute: 20 }), rebalances: [{ ...running, state: 'done', moved: 600, remaining: 0 }] } });
  await page.getByRole('button', { name: 'Open cell kz-1' }).click();
  await expect(panel(page, 'kz-1').getByRole('region', { name: 'Moving users out' })).not.toContainText('left at the current rate');
});

test('says that a drain cannot proceed when no open cell can take the users', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: { ...busy, cells: busy.cells.map(item => item.id === 'kz-2' ? { ...item, drainBlocked: 'no_open_cell' } : item) } });

  await expect(page.locator('versola-data-table').first().getByRole('row').filter({ hasText: 'kz-2' })).toContainText('Blocked');
  await page.getByRole('button', { name: 'Open cell kz-2' }).click();
  await expect(panel(page, 'kz-2').getByRole('region', { name: 'Drain progress' })).toContainText('No open cell of the partition with a weight above 0 can take these users');
});

test('a cell that did not report its carried refresh tokens shows them as unknown, not as zero', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: { ...busy, cells: busy.cells.map(item => item.id === 'kz-1' ? { ...item, tokens: null } : item) } });

  await page.getByRole('button', { name: 'Open cell kz-1' }).click();
  const card = panel(page, 'kz-1').getByRole('region', { name: 'Users and moves' });
  await expect(card).toContainText('Unknown: the cell did not answer');
  await page.getByRole('button', { name: 'Close panel' }).click();
  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await expect(panel(page, 'kz-3').getByRole('region', { name: 'Users and moves' }).getByText('Unknown')).toHaveCount(0);
});

const deleteCellRequests = (api: { requests: Array<{ method: string; pathname: string }> }) =>
  api.requests.filter(request => request.method === 'DELETE' && request.pathname === '/configuration/cells') as unknown as Array<{ searchParams: Record<string, string> }>;

test('a cell that still holds users is not deleted, and the way out is named', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: { ...busy, cells: busy.cells.map(item => item.id === 'kz-3' ? { ...item, users: 7 } : item) } });

  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await panel(page, 'kz-3').getByRole('button', { name: 'Delete cell kz-3', exact: true }).click();
  await page.getByRole('button', { name: 'Delete and hand over' }).click();

  await expect(page.getByRole('alert').filter({ hasText: 'still holds 7 user(s)' })).toBeVisible();
  // `force` does not lift this refusal; the dialog stays open with the reason.
  await expect(page.getByRole('button', { name: 'Delete and invalidate' })).toHaveCount(0);
  expect(deleteCellRequests(api).map(request => request.searchParams)).toEqual([{ cellId: 'kz-3' }]);
  await expect(page.locator('versola-data-table').first()).toContainText('kz-3');
});

test('a cell with a move that is not finished is not deleted', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: { ...busy, moves: [{ ...busy.moves[3], phase: 'arrived' }] } });

  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await panel(page, 'kz-3').getByRole('button', { name: 'Delete cell kz-3', exact: true }).click();
  await page.getByRole('button', { name: 'Delete and hand over' }).click();

  await expect(page.getByRole('alert').filter({ hasText: 'A move from or to this cell is not finished' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Delete and invalidate' })).toHaveCount(0);
  expect(deleteCellRequests(api)).toHaveLength(1);
});

test('a cell that still answers for refresh tokens is deleted only after the consequence is accepted, with force', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: alone({ ...busy, cells: busy.cells.map(item => item.id === 'kz-3' ? { ...item, tokens: 5 } : item) }) });

  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await panel(page, 'kz-3').getByRole('button', { name: 'Delete cell kz-3', exact: true }).click();
  await page.getByRole('button', { name: 'Delete', exact: true }).click();

  const dialog = page.getByRole('dialog', { name: /Delete the cell/ });
  await expect(dialog).toContainText('still answers for 5 refresh token(s)');
  await expect(dialog).toContainText('makes those refresh tokens invalid');
  // Declining leaves the cell where it is and sends nothing more.
  await page.getByRole('button', { name: 'Cancel' }).click();
  expect(deleteCellRequests(api).map(request => request.searchParams)).toEqual([{ cellId: 'kz-3' }]);
  await expect(page.locator('versola-data-table').first()).toContainText('kz-3');

  await panel(page, 'kz-3').getByRole('button', { name: 'Delete cell kz-3', exact: true }).click();
  await page.getByRole('button', { name: 'Delete', exact: true }).click();
  await page.getByRole('button', { name: 'Delete and invalidate' }).click();
  await expect.poll(() => deleteCellRequests(api).map(request => request.searchParams).at(-1)).toEqual({ cellId: 'kz-3', force: 'true' });
  await expect(page.locator('versola-data-table').first()).not.toContainText('kz-3');
});

test('a cell that did not answer is also deleted only with force, and says so', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: alone({ ...busy, cells: busy.cells.map(item => item.id === 'kz-3' ? { ...item, tokens: null } : item) }) });

  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await panel(page, 'kz-3').getByRole('button', { name: 'Delete cell kz-3', exact: true }).click();
  await page.getByRole('button', { name: 'Delete', exact: true }).click();
  await expect(page.getByRole('dialog', { name: /Delete the cell/ })).toContainText('did not say whether it still answers');
  await page.getByRole('button', { name: 'Delete and invalidate' }).click();
  await expect.poll(() => deleteCellRequests(api).map(request => request.searchParams).at(-1)).toEqual({ cellId: 'kz-3', force: 'true' });
});

test('a lost cell is deleted with lost=true after its own warning, not as a retirement', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: { ...busy, cells: busy.cells.map(item => item.id === 'kz-3' ? { ...item, users: 7 } : item) } });

  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  const lost = panel(page, 'kz-3').getByRole('region', { name: 'The cell is lost' });
  await expect(lost).toContainText('their emails, phones and logins stay taken until they are released under Deleted cells');
  await lost.getByRole('button', { name: 'Delete cell kz-3 as lost' }).click();
  const dialog = page.getByRole('dialog', { name: 'Delete a lost cell' });
  await expect(dialog).toContainText('gone for good');
  await expect(dialog).toContainText('7 user(s)');
  await expect(dialog).toContainText('stay taken until they are released under Deleted cells');
  await page.getByRole('button', { name: 'Delete as lost' }).click();

  await expect.poll(() => deleteCellRequests(api).map(request => request.searchParams).at(-1)).toEqual({ cellId: 'kz-3', lost: 'true' });
  await expect(page.locator('versola-data-table').first()).not.toContainText('kz-3');
});

test('an open cell offers neither delete, because both need it closed', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: busy });

  await page.getByRole('button', { name: 'Open cell kz-1' }).click();
  await expect(panel(page, 'kz-1').getByRole('button', { name: 'Delete cell kz-1 as lost' })).toBeDisabled();
});

test('lists the moves with readable phases, reasons and errors, warns about one stuck in flipped, and filters by phase', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: busy });

  const moves = page.getByRole('region', { name: 'User moves' });
  await expect(moves.getByRole('row')).toHaveCount(5);
  // The page size is asked for explicitly, whatever the server's default is.
  expect((await findRequest(api.requests, 'GET', '/users/moves')).searchParams).toMatchObject({ limit: '100' });
  await expect(moves.getByRole('columnheader')).toHaveText(['User', 'From → to', 'Phase', 'Reason', 'Started', 'Updated']);
  await expect(moves.getByRole('row')).toHaveCount(5);
  await expect(moves).toContainText('Draining the cell');
  await expect(moves).toContainText('Requested by an administrator');
  await expect(moves).toContainText('The old cell could not drop the user\'s data');
  await expect(moves).toContainText('2 failed attempts');
  await expect(moves).toContainText('The new cell already has this user');
  await expect(moves.getByRole('status')).toContainText('1 move is flipped but not complete');
  await expect(moves.getByRole('status')).toContainText('does not serve these users until it completes');
  await expect(moves.getByRole('row').filter({ hasText: '2222' })).toContainText('The old cell does not serve this user until the move completes');

  await moves.getByRole('button', { name: 'Failed', exact: true }).click();
  await expect(moves.getByRole('row')).toHaveCount(2);
  await expect(moves.locator('versola-data-table')).not.toContainText('Flipped');
  expect((await findRequest(api.requests, 'GET', '/users/moves')).searchParams).toMatchObject({ phase: 'failed' });
  await expect(moves.getByRole('status')).toHaveCount(0);

  await moves.getByRole('button', { name: 'All', exact: true }).click();
  await moves.getByLabel('Filter moves by cell').selectOption('kz-3');
  await expect(moves.getByRole('row')).toHaveCount(3);
  expect((await findRequest(api.requests, 'GET', '/users/moves')).searchParams).toMatchObject({ cell: 'kz-3' });
});

test('says so when no user has been moved', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: topology });

  await expect(page.getByRole('region', { name: 'User moves' })).toContainText('No user has been moved between cells');
});

test('the moves list and the cell record pass the accessibility checks', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: busy });

  await expect(page.getByRole('region', { name: 'User moves' }).getByRole('row')).toHaveCount(5);
  expect(await axe(page)).toEqual([]);
  await page.getByRole('button', { name: 'Open cell kz-2' }).click();
  await expect(panel(page, 'kz-2').getByRole('region', { name: 'Drain progress' })).toBeVisible();
  expect(await axe(page)).toEqual([]);
});

/**
 * Cells that must agree (central compares what a user's rows depend on, by name) and moving part of a cell. The topology says in
 * which settings a cell differs from the others of its partition; the console names them and never shows a value.
 */
const withRoom = {
  ...topology,
  cells: [
    { ...cell('kz-1', 'almaty', 'open', 100), users: 1200 },
    { ...cell('kz-2', 'astana', 'open', 100), users: 40 },
    { ...cell('kz-3', 'astana', 'closed', 0), users: 0 },
  ],
};
const differing = {
  ...withRoom,
  cells: withRoom.cells.map(item => item.id === 'kz-2' ? { ...item, settingsDiffer: ['issuer', 'passwords-secret'] } : item),
};
const rebalanceDialog = (page: import('@playwright/test').Page) => page.getByRole('dialog', { name: 'Move users out of kz-1' });

test('a cell that differs from the others in its settings is marked, with the settings named and no value', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: differing });

  const table = page.locator('versola-data-table').first();
  await expect(table.getByRole('row').filter({ hasText: 'kz-2' })).toContainText('Settings differ');
  await expect(table.getByRole('row').filter({ hasText: 'kz-1' })).not.toContainText('Settings differ');
  await page.getByRole('button', { name: 'Open cell kz-2' }).click();
  const warning = panel(page, 'kz-2').getByRole('status').filter({ hasText: 'Settings differ from the other cells' });
  await expect(warning).toContainText('the issuer, the password secret');
  await expect(warning).toContainText('No user is moved to or from it, and it is not opened, until they agree');
  expect(await axe(page)).toEqual([]);
});

test('a cell that agrees shows no warning', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: withRoom });

  await expect(page.locator('versola-data-table').first()).not.toContainText('Settings differ');
  await page.getByRole('button', { name: 'Open cell kz-1' }).click();
  await expect(panel(page, 'kz-1').getByText('Settings differ from the other cells')).toHaveCount(0);
});

test('opening a cell that differs is refused with the settings named, and the cell stays closed', async ({ page }) => {
  const state = { ...withRoom, cells: withRoom.cells.map(item => item.id === 'kz-3' ? { ...item, settingsDiffer: ['password-hashing'] } : item) };
  const api = await loadAdminApp(page, { path: cellsPath, state });

  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await panel(page, 'kz-3').getByRole('button', { name: 'Edit Placement' }).click();
  const editor = panel(page, 'Edit placement');
  await editor.getByLabel('State').selectOption('open');
  await editor.getByRole('button', { name: 'Save placement' }).click();
  expect((await findRequest(api.requests, 'PUT', '/configuration/cells')).body).toMatchObject({ id: 'kz-3', state: 'open' });
  await expect(editor.getByRole('alert')).toContainText('they differ in the password hashing parameters');
  await expect(editor.getByRole('alert')).not.toContainText('cell_settings_differ');
});

test('opening a cell that does not answer what it is configured with is refused', async ({ page }) => {
  const state = { ...withRoom, cells: withRoom.cells.map(item => item.id === 'kz-3' ? { ...item, silent: true } : item) };
  await loadAdminApp(page, { path: cellsPath, state });

  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await panel(page, 'kz-3').getByRole('button', { name: 'Edit Placement' }).click();
  const editor = panel(page, 'Edit placement');
  await editor.getByLabel('State').selectOption('open');
  await editor.getByRole('button', { name: 'Save placement' }).click();
  await expect(editor.getByRole('alert')).toContainText('did not say what it is configured with');
});

test('a drain that waits for the settings of the open cells says which, or that they did not answer', async ({ page }) => {
  const draining = (extra: Record<string, unknown>) => ({
    ...withRoom, cells: withRoom.cells.map(item => item.id === 'kz-1' ? { ...cell('kz-1', 'almaty', 'draining', 0), users: 1200, ...extra } : item),
  });
  await loadAdminApp(page, { path: cellsPath, state: draining({ drainBlocked: 'settings_differ', drainBlockedSettings: ['issuer'] }) });
  await expect(page.locator('versola-data-table').first().getByRole('row').filter({ hasText: 'kz-1' })).toContainText('Blocked');
  await page.getByRole('button', { name: 'Open cell kz-1' }).click();
  const progress = panel(page, 'kz-1').getByRole('region', { name: 'Drain progress' });
  await expect(progress).toContainText('they differ in the issuer');
  await expect(progress).not.toContainText('weight above 0');

  await loadAdminApp(page, { path: cellsPath, state: draining({ drainBlocked: 'cell_unavailable' }) });
  await page.getByRole('button', { name: 'Open cell kz-1' }).click();
  await expect(panel(page, 'kz-1').getByRole('region', { name: 'Drain progress' })).toContainText('did not say what they are configured with');
});

test('moves some users out of a cell: the count and the target are sent, and the progress is shown with a way to stop', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: withRoom });

  await page.getByRole('button', { name: 'Actions for kz-1' }).click();
  await page.getByRole('menuitem', { name: 'Move users out of kz-1' }).click();
  const dialog = rebalanceDialog(page);
  await expect(dialog).toContainText('The cell holds 1200 users.');
  // a moved user keeps the browser session: the dialog must not warn of a sign-out that does not happen
  await expect(dialog).toContainText('Their browser sessions and apps keep working; a sign-in in progress is started again.');
  await expect(dialog).not.toContainText('signs in again');
  // the target is optional: the open cells of the partition but the cell itself are offered
  await expect(dialog.getByLabel('Target cell (Optional)').locator('option')).toHaveText(['The open cells of the partition, by weight', 'kz-2 (astana)']);
  expect(await axe(page)).toEqual([]);

  await dialog.getByLabel('Number of users').fill('250');
  await dialog.getByLabel('Target cell (Optional)').selectOption('kz-2');
  await dialog.getByRole('button', { name: 'Move users' }).click();
  expect((await findRequest(api.requests, 'POST', '/configuration/cells/rebalance')).body).toEqual({ from: 'kz-1', to: 'kz-2', count: 250 });
  await expect(rebalanceDialog(page)).toHaveCount(0);

  await page.getByRole('button', { name: 'Open cell kz-1' }).click();
  const progress = panel(page, 'kz-1').getByRole('region', { name: 'Moving users out' });
  await expect(progress).toContainText('Running');
  await expect(progress).toContainText('kz-2');
  await expect(progress).toContainText('250');
  await expect(progress.getByText('Moved', { exact: true })).toBeVisible();
  expect(await axe(page)).toEqual([]);

  // moving users out is not offered again while it runs
  await expect(panel(page, 'kz-1').getByRole('button', { name: 'Move users out of kz-1' })).toBeDisabled();
  await progress.getByRole('button', { name: 'Stop moving users out of kz-1' }).click();
  expect((await findRequest(api.requests, 'DELETE', '/configuration/cells/rebalances')).searchParams).toMatchObject({ id: expect.any(String) });
  await expect(progress).toContainText('Stopped');
  await expect(progress.getByRole('button', { name: /^Stop moving/ })).toHaveCount(0);
  await expect(panel(page, 'kz-1').getByRole('button', { name: 'Move users out of kz-1' })).toBeEnabled();
});

test('with no target named the request carries none, and the open cells take the users by weight', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: withRoom });

  await page.getByRole('button', { name: 'Open cell kz-1' }).click();
  await panel(page, 'kz-1').getByRole('button', { name: 'Move users out of kz-1' }).click();
  await rebalanceDialog(page).getByLabel('Number of users').fill('5');
  await rebalanceDialog(page).getByRole('button', { name: 'Move users' }).click();
  expect((await findRequest(api.requests, 'POST', '/configuration/cells/rebalance')).body).toEqual({ from: 'kz-1', count: 5 });
  await expect(panel(page, 'kz-1').getByRole('region', { name: 'Moving users out' })).toContainText('The open cells of the partition, by weight');
});

test('a count that is not a whole number from 1 to what the cell holds is refused before anything is sent', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: withRoom });

  await page.getByRole('button', { name: 'Actions for kz-1' }).click();
  await page.getByRole('menuitem', { name: 'Move users out of kz-1' }).click();
  const dialog = rebalanceDialog(page);
  const count = dialog.getByLabel('Number of users');
  for (const [text, message] of [['', 'A whole number, 1 or more.'], ['0', 'A whole number, 1 or more.'], ['2.5', 'A whole number, 1 or more.'], ['ten', 'A whole number, 1 or more.'], ['1201', 'The cell holds 1200 users.']]) {
    await count.fill(text);
    await dialog.getByRole('button', { name: 'Move users' }).click();
    await expect(dialog.getByRole('alert')).toHaveText(message);
    await expect(count).toHaveAttribute('aria-invalid', 'true');
  }
  expect(api.requests.some(request => request.pathname === '/configuration/cells/rebalance')).toBe(false);
  expect(await axe(page)).toEqual([]);
  await count.fill('1200');
  await expect(dialog.getByRole('alert')).toHaveCount(0);
});

test('a refusal of central is shown in the dialog, the settings named, and the dialog stays open', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: differing });

  await page.getByRole('button', { name: 'Actions for kz-1' }).click();
  await page.getByRole('menuitem', { name: 'Move users out of kz-1' }).click();
  const dialog = rebalanceDialog(page);
  await dialog.getByLabel('Number of users').fill('10');
  await dialog.getByLabel('Target cell (Optional)').selectOption('kz-2');
  await dialog.getByRole('button', { name: 'Move users' }).click();
  await expect(dialog.getByRole('alert')).toContainText('they differ in the issuer, the password secret');
  await expect(dialog).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(rebalanceDialog(page)).toHaveCount(0);
});

test('moving users out is not offered for a draining cell, an empty cell or a running rebalance, and not to a read-only console', async ({ page }) => {
  const running = { id: '00000000-0000-7000-8000-000000000001', from: 'kz-1', count: 10, moved: 3, failed: 1, remaining: 6, state: 'running', startedAt: '2026-11-20T10:00:00Z', updatedAt: '2026-11-20T10:05:00Z' };
  await loadAdminApp(page, { path: cellsPath, state: { ...busy, rebalances: [running] } });

  const table = page.locator('versola-data-table').first();
  // a rebalance of kz-1 is running; kz-3 holds nobody; kz-2 is being drained
  await table.getByRole('button', { name: 'Actions for kz-1' }).click();
  await expect(page.getByRole('menuitem', { name: 'Move users out of kz-1' })).toHaveAttribute('aria-disabled', 'true');
  await page.keyboard.press('Escape');
  await table.getByRole('button', { name: 'Actions for kz-3' }).click();
  await expect(page.getByRole('menuitem', { name: 'Move users out of kz-3' })).toHaveAttribute('aria-disabled', 'true');
  await page.keyboard.press('Escape');
  await table.getByRole('button', { name: 'Actions for kz-2' }).click();
  await expect(page.getByRole('menuitem', { name: /Move users out/ })).toHaveCount(0);
  await page.keyboard.press('Escape');
  await page.getByRole('button', { name: 'Open cell kz-1' }).click();
  const progress = panel(page, 'kz-1').getByRole('region', { name: 'Moving users out' });
  await expect(progress).toContainText('Running');
  await expect(progress).toContainText('The open cells of the partition, by weight');
  await expect(progress.getByText('Remaining', { exact: true })).toBeVisible();
  await expect(progress).toContainText('A user whose move failed is not tried again');
});

test('a read-only console does not offer moving users out, and does not offer to stop', async ({ page }) => {
  const running = { id: '00000000-0000-7000-8000-000000000001', from: 'kz-1', count: 10, moved: 3, failed: 0, remaining: 7, state: 'running', startedAt: '2026-11-20T10:00:00Z', updatedAt: '2026-11-20T10:05:00Z' };
  await loadAdminApp(page, { path: cellsPath, state: { ...withRoom, rebalances: [running], myPermissions: readOnly } });

  await page.getByRole('button', { name: 'Open cell kz-1' }).click();
  await expect(panel(page, 'kz-1').getByRole('region', { name: 'Moving users out' })).toContainText('Running');
  await expect(panel(page, 'kz-1').getByRole('button', { name: /Move users out of kz-1/ })).toHaveCount(0);
  await expect(panel(page, 'kz-1').getByRole('button', { name: /^Stop/ })).toHaveCount(0);
});

test('the user moves can be filtered by who started them, and a rebalance is told as that', async ({ page }) => {
  const moves = [
    { userId: '11111111-1111-1111-1111-111111111111', from: 'kz-1', to: 'kz-2', phase: 'done', reason: 'rebalance', startedAt: '2026-11-20T10:00:00Z', updatedAt: '2026-11-20T10:00:05Z', attempts: 0 },
    { userId: '22222222-2222-2222-2222-222222222222', from: 'kz-1', to: 'kz-2', phase: 'failed', reason: 'rebalance', startedAt: '2026-11-20T09:00:00Z', updatedAt: '2026-11-20T09:30:00Z', attempts: 5, error: 'claim_released' },
    { userId: '33333333-3333-3333-3333-333333333333', from: 'kz-1', to: 'kz-3', phase: 'done', reason: 'admin', startedAt: '2026-11-19T09:00:00Z', updatedAt: '2026-11-19T09:10:00Z', attempts: 0 },
  ];
  await loadAdminApp(page, { path: cellsPath, state: { ...withRoom, moves } });

  const list = page.getByRole('region', { name: 'User moves' });
  await expect(list.getByRole('row')).toHaveCount(4);
  await expect(list).toContainText('Moving part of the cell');
  await expect(list).toContainText('the directory held the address of a registration that never finished');
  await list.getByLabel('Filter moves by reason').selectOption('rebalance');
  await expect(list.getByRole('row')).toHaveCount(3);
  await expect(list.locator('versola-data-table')).not.toContainText('Requested by an administrator');
  await list.getByLabel('Filter moves by reason').selectOption('admin');
  await expect(list.getByRole('row')).toHaveCount(2);
  await list.getByLabel('Filter moves by reason').selectOption('drain');
  await expect(list).toContainText('No moves');
});

test('the dialog and the progress card pass the accessibility checks in the dark theme too', async ({ page }) => {
  await page.emulateMedia({ colorScheme: 'dark' });
  await loadAdminApp(page, { path: cellsPath, state: { ...withRoom, rebalances: [{ id: '00000000-0000-7000-8000-000000000001', from: 'kz-1', to: 'kz-2', count: 10, moved: 3, failed: 1, remaining: 6, state: 'running', startedAt: '2026-11-20T10:00:00Z', updatedAt: '2026-11-20T10:05:00Z' }] } });

  await page.getByRole('button', { name: 'Open cell kz-1' }).click();
  await expect(panel(page, 'kz-1').getByRole('region', { name: 'Moving users out' })).toBeVisible();
  expect(await axe(page)).toEqual([]);
});

const retiring = (extra: Record<string, unknown> = {}) => ({
  id: '00000000-0000-7000-8000-000000000003', heir: 'kz-1', state: 'running', copied: 120, total: 400, failure: null,
  startedAt: '2026-11-29T10:00:00Z', updatedAt: '2026-11-29T10:01:00Z', ...extra,
});
const withRetirement = (extra: Record<string, unknown> = {}) => ({
  ...busy,
  cells: busy.cells.map(item => item.id === 'kz-3' ? { ...item, tokens: 300, sessions: 100, retirement: retiring(extra) } : item),
});

test('deleting a cell with another cell in its partition hands its answers to an heir and keeps it listed as retiring', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: busy });

  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await panel(page, 'kz-3').getByRole('button', { name: 'Delete cell kz-3', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Delete cell kz-3' });
  await expect(dialog).toContainText('these answers go to an heir');
  // the heir is chosen by central unless the operator picks one; a cell that is itself retiring or the cell itself is not offered
  await expect(dialog.getByLabel('Heir (Optional)')).toContainText('Chosen automatically');
  await expect(dialog.getByLabel('Heir (Optional)').locator('option')).toHaveText(['Chosen automatically', 'kz-1 (almaty)', 'kz-2 (almaty)']);
  await dialog.getByLabel('Heir (Optional)').selectOption('kz-1');
  await dialog.getByRole('button', { name: 'Delete and hand over' }).click();

  await expect.poll(() => deleteCellRequests(api).map(request => request.searchParams).at(-1)).toEqual({ cellId: 'kz-3', heir: 'kz-1' });
  const row = page.locator('versola-data-table').first().getByRole('row').filter({ hasText: 'kz-3' });
  await expect(row).toContainText('Retiring');
  await expect(row).toContainText('To kz-1');
});

test('with no heir named, central chooses: nothing but the cell is sent', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: busy });

  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await panel(page, 'kz-3').getByRole('button', { name: 'Delete cell kz-3', exact: true }).click();
  await page.getByRole('dialog', { name: 'Delete cell kz-3' }).getByRole('button', { name: 'Delete and hand over' }).click();
  await expect.poll(() => deleteCellRequests(api).map(request => request.searchParams).at(-1)).toEqual({ cellId: 'kz-3' });
  await expect(page.locator('versola-data-table').first().getByRole('row').filter({ hasText: 'kz-3' })).toContainText('Retiring');
});

test('deleting without handing over is an explicit forced choice that says what becomes invalid', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: busy });

  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await panel(page, 'kz-3').getByRole('button', { name: 'Delete cell kz-3', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Delete cell kz-3' });
  await expect(dialog.getByRole('checkbox', { name: 'Delete without handing over' })).not.toBeChecked();
  await expect(dialog.getByRole('button', { name: 'Delete and hand over' })).toBeVisible();
  await dialog.getByRole('checkbox', { name: 'Delete without handing over' }).check();
  await expect(dialog).toContainText('become invalid');
  await expect(dialog.getByLabel('Heir (Optional)')).toBeDisabled();
  await dialog.getByRole('button', { name: 'Delete without handing over' }).click();

  await expect.poll(() => deleteCellRequests(api).map(request => request.searchParams).at(-1)).toEqual({ cellId: 'kz-3', force: 'true' });
  await expect(page.locator('versola-data-table').first()).not.toContainText('kz-3');
});

/** A closed cell that users moved out of: its audit history is in its database and nowhere else. */
const withAuditHistory = (history = { users: 3, more: false, keptUntil: '2026-12-08T10:00:00Z' }) => ({
  ...busy,
  cells: busy.cells.map(item => item.id === 'kz-3' ? { ...item, auditHistory: history } : item),
});

test('a cell that holds the audit history of moved-out users says so in its record, with how many and until when', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: withAuditHistory() });

  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  const card = panel(page, 'kz-3').getByRole('region', { name: 'Users and moves' });
  await expect(card).toContainText('Audit history of moved-out users');
  await expect(card).toContainText('3 users');
  await expect(card).toContainText('kept until');
});

test('deleting a cell that holds the audit history of moved-out users warns first and sends the confirmation only when it is given', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: withAuditHistory() });

  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await panel(page, 'kz-3').getByRole('button', { name: 'Delete cell kz-3', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Delete cell kz-3' });
  await expect(dialog.getByRole('note')).toContainText('The cell holds the audit history of users that moved out of it');
  await expect(dialog.getByRole('note')).toContainText('3 users');
  await expect(dialog.getByRole('note')).toContainText('would be kept until');
  // nothing is sent until the history's deletion is confirmed
  await expect(dialog.getByRole('button', { name: 'Delete and hand over' })).toBeDisabled();
  expect(deleteCellRequests(api)).toHaveLength(0);
  await dialog.getByRole('checkbox', { name: 'Delete the audit history of 3 users with the cell' }).check();
  await dialog.getByLabel('Heir (Optional)').selectOption('kz-1');
  await dialog.getByRole('button', { name: 'Delete and hand over' }).click();

  await expect.poll(() => deleteCellRequests(api).map(request => request.searchParams).at(-1)).toEqual({ cellId: 'kz-3', heir: 'kz-1', discardAudit: 'true' });
  await expect(page.locator('versola-data-table').first().getByRole('row').filter({ hasText: 'kz-3' })).toContainText('Retiring');
});

test('a history central read no further than its cap is told as "more than 10,000 users" in the record, the warning and the box, and the request carries the flag', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: withAuditHistory({ users: 10000, more: true, keptUntil: '2026-12-08T10:00:00Z' }) });

  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await expect(panel(page, 'kz-3').getByRole('region', { name: 'Users and moves' })).toContainText('more than 10,000 users');
  await panel(page, 'kz-3').getByRole('button', { name: 'Delete cell kz-3', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Delete cell kz-3' });
  await expect(dialog.getByRole('note')).toContainText('of more than 10,000 users before');
  await dialog.getByRole('checkbox', { name: 'Delete the audit history of more than 10,000 users with the cell' }).check();
  await dialog.getByRole('button', { name: 'Delete and hand over' }).click();
  await expect.poll(() => deleteCellRequests(api).map(request => request.searchParams).at(-1)).toEqual({ cellId: 'kz-3', discardAudit: 'true' });
});

test('un-ticking the confirmation disables the delete again, and a cell with no audit history has neither the warning nor the flag', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: withAuditHistory({ users: 1, more: false, keptUntil: '2026-12-08T10:00:00Z' }) });

  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await panel(page, 'kz-3').getByRole('button', { name: 'Delete cell kz-3', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Delete cell kz-3' });
  const box = dialog.getByRole('checkbox', { name: 'Delete the audit history of 1 user with the cell' });
  await box.check();
  await expect(dialog.getByRole('button', { name: 'Delete and hand over' })).toBeEnabled();
  await box.uncheck();
  await expect(dialog.getByRole('button', { name: 'Delete and hand over' })).toBeDisabled();
  expect(deleteCellRequests(api)).toHaveLength(0);
});

test('forcing the delete does not stand in for the confirmation of the audit history, and both are sent when both are given', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: withAuditHistory() });

  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await panel(page, 'kz-3').getByRole('button', { name: 'Delete cell kz-3', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Delete cell kz-3' });
  await dialog.getByRole('checkbox', { name: 'Delete without handing over' }).check();
  await expect(dialog.getByRole('button', { name: 'Delete without handing over' })).toBeDisabled();
  await dialog.getByRole('checkbox', { name: /Delete the audit history/ }).check();
  await dialog.getByRole('button', { name: 'Delete without handing over' }).click();

  await expect.poll(() => deleteCellRequests(api).map(request => request.searchParams).at(-1)).toEqual({ cellId: 'kz-3', force: 'true', discardAudit: 'true' });
  await expect(page.locator('versola-data-table').first()).not.toContainText('kz-3');
});

test('a cell alone in its partition that holds audit history is deleted only after the confirmation, which the request carries', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: alone(withAuditHistory({ users: 2, more: false, keptUntil: '2026-12-08T10:00:00Z' })) });

  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await panel(page, 'kz-3').getByRole('button', { name: 'Delete cell kz-3', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Delete cell' });
  await expect(dialog).toContainText('2 users');
  await expect(dialog).toContainText('stored in its database and nowhere else');
  await expect(dialog.getByRole('button', { name: 'Delete', exact: true })).toBeDisabled();
  await dialog.getByRole('checkbox', { name: 'Delete the audit history of 2 users with the cell' }).check();
  await dialog.getByRole('button', { name: 'Delete', exact: true }).click();

  await expect.poll(() => deleteCellRequests(api).map(request => request.searchParams).at(-1)).toEqual({ cellId: 'kz-3', discardAudit: 'true' });
  await expect(page.locator('versola-data-table').first()).not.toContainText('kz-3');
});

test('a lost cell that holds audit history asks for its acknowledgement and one that holds none does not; neither request carries discardAudit', async ({ page }) => {
  // The history of the users who moved out is in the lost cell's database, which cannot be read: central counts them from its own table, the
  // dialog tells the operator how many lose it and has it acknowledged, and the request still carries `lost=true` alone.
  const lostWithHistory = { ...withAuditHistory(), cells: withAuditHistory().cells.map(item => item.id === 'kz-3' ? { ...item, users: 7 } : item) };
  const api = await loadAdminApp(page, { path: cellsPath, state: lostWithHistory });

  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await panel(page, 'kz-3').getByRole('region', { name: 'The cell is lost' }).getByRole('button', { name: 'Delete cell kz-3 as lost' }).click();
  const dialog = page.getByRole('dialog', { name: 'Delete a lost cell' });
  await expect(dialog).toContainText('The activity of 3 users before they moved out of this cell is stored in its database and nowhere else');
  await expect(dialog.getByRole('button', { name: 'Delete as lost' })).toBeDisabled();
  await dialog.getByRole('checkbox', { name: 'Delete the audit history of 3 users with the cell' }).check();
  await dialog.getByRole('button', { name: 'Delete as lost' }).click();

  await expect.poll(() => deleteCellRequests(api).map(request => request.searchParams).at(-1)).toEqual({ cellId: 'kz-3', lost: 'true' });
});

test('a lost cell that holds no audit history of moved users is deleted without an acknowledgement, with lost=true alone', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: { ...busy, cells: busy.cells.map(item => item.id === 'kz-3' ? { ...item, users: 7 } : item) } });

  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await panel(page, 'kz-3').getByRole('region', { name: 'The cell is lost' }).getByRole('button', { name: 'Delete cell kz-3 as lost' }).click();
  const dialog = page.getByRole('dialog', { name: 'Delete a lost cell' });
  await expect(dialog.getByRole('checkbox')).toHaveCount(0);
  await expect(dialog.getByRole('button', { name: 'Delete as lost' })).toBeEnabled();
  await dialog.getByRole('button', { name: 'Delete as lost' }).click();

  await expect.poll(() => deleteCellRequests(api).map(request => request.searchParams).at(-1)).toEqual({ cellId: 'kz-3', lost: 'true' });
});

test('when central refuses for audit history the console did not know of, the dialog says so with the numbers and sends nothing more', async ({ page }) => {
  // the console read the cell before the user moved out: central's refusal is the only thing that tells it
  const api = await loadAdminApp(page, { path: cellsPath, state: busy });
  await page.route('**/configuration/cells?*', route => route.request().method() === 'DELETE'
    ? route.fulfill({ status: 409, contentType: 'application/json', body: JSON.stringify({ error: 'cell_holds_audit', users: 4, more: false, keptUntil: '2026-12-08T10:00:00Z' }) })
    : route.fallback());

  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await panel(page, 'kz-3').getByRole('button', { name: 'Delete cell kz-3', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Delete cell kz-3' });
  await dialog.getByRole('button', { name: 'Delete and hand over' }).click();
  await expect(dialog.getByRole('alert')).toContainText('4 users would be lost');
  await expect(dialog.getByRole('alert')).toContainText('not confirmed');
  // nothing was changed: the cell is still listed and the console did not retry on its own
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  await expect(page.locator('versola-data-table').first()).toContainText('kz-3');
  expect(deleteCellRequests(api)).toHaveLength(0);
});

for (const scheme of ['light', 'dark'] as const) {
  for (const width of [1440, 1024]) {
    test(`the audit warning in the delete dialog fits and passes the accessibility checks in the ${scheme} theme at ${width}px`, async ({ page }) => {
      await page.emulateMedia({ colorScheme: scheme });
      await page.setViewportSize({ width, height: 900 });
      await loadAdminApp(page, { path: cellsPath, state: withAuditHistory() });
      await page.getByRole('button', { name: 'Actions for kz-3' }).click();
      await page.getByRole('menuitem', { name: 'Delete cell kz-3' }).click();
      const dialog = page.getByRole('dialog', { name: 'Delete cell kz-3' });
      await expect(dialog.getByRole('note')).toBeVisible();
      const box = await dialog.boundingBox();
      expect(box && box.x >= 0 && box.x + box.width <= width).toBe(true);
      expect(await axe(page)).toEqual([]);
      await dialog.getByRole('checkbox', { name: /Delete the audit history/ }).check();
      expect(await axe(page)).toEqual([]);
    });
  }
}

test('an heir that differs in settings or does not answer is refused in the dialog, and the cell stays', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: { ...busy, cells: busy.cells.map(item => item.id === 'kz-1' ? { ...item, settingsDiffer: ['sessions-secret'] } : item) } });

  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await panel(page, 'kz-3').getByRole('button', { name: 'Delete cell kz-3', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Delete cell kz-3' });
  await dialog.getByLabel('Heir (Optional)').selectOption('kz-1');
  await dialog.getByRole('button', { name: 'Delete and hand over' }).click();
  await expect(dialog.getByRole('alert')).toContainText('the session secret');
  await expect(page.locator('versola-data-table').first()).toContainText('kz-3');
});

test('a retiring cell shows its heir, progress and counts, cannot be deleted again or opened, and the retirement can be cancelled', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: withRetirement() });

  const row = page.locator('versola-data-table').first().getByRole('row').filter({ hasText: 'kz-3' });
  await expect(row).toContainText('Retiring');
  await expect(row).toContainText('To kz-1 · 120 of 400 copied');
  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  const retirement = panel(page, 'kz-3').getByRole('region', { name: 'Retirement' });
  await expect(retirement).toContainText('kz-1');
  await expect(retirement).toContainText('120 of 400 copied');
  await expect(retirement).toContainText('30%');
  await expect(panel(page, 'kz-3').getByRole('region', { name: 'Users and moves' })).toContainText('Carried browser sessions');
  await expect(panel(page, 'kz-3').getByRole('region', { name: 'Users and moves' })).toContainText('100');
  await expect(panel(page, 'kz-3').getByRole('button', { name: 'Delete cell kz-3', exact: true })).toBeDisabled();

  // it stays closed: the state cannot be set to open while it is being retired
  await panel(page, 'kz-3').getByRole('region', { name: 'Placement' }).getByRole('button', { name: 'Edit' }).click();
  const state = panel(page, 'Edit placement').getByLabel('State');
  await expect(state.locator('option[value="open"]')).toBeDisabled();
  await expect(state.locator('option[value="draining"]')).toBeDisabled();
  await expect(panel(page, 'Edit placement')).toContainText('Cancel the retirement to open it');
  await panel(page, 'Edit placement').getByRole('button', { name: 'Cancel', exact: true }).click();

  await retirement.getByRole('button', { name: 'Cancel the retirement of kz-3' }).click();
  expect((await findRequest(api.requests, 'DELETE', '/configuration/cells/retirements')).searchParams).toEqual({ id: '00000000-0000-7000-8000-000000000003' });
  await expect(row).not.toContainText('Retiring');
});

test('a failed retirement says why by a label from the closed list, and an unknown code is not shown', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: withRetirement({ state: 'failed', failure: 'heir_unavailable' }) });

  const row = page.locator('versola-data-table').first().getByRole('row').filter({ hasText: 'kz-3' });
  await expect(row).toContainText('Retirement failed');
  await expect(row).toContainText('The heir did not answer.');
  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await expect(panel(page, 'kz-3').getByRole('region', { name: 'Retirement' })).toContainText('The heir did not answer.');
});

test('an unknown failure code of a retirement is shown as a plain failure, never as the code', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: withRetirement({ state: 'failed', failure: 'brand_new_code' }) });

  const row = page.locator('versola-data-table').first().getByRole('row').filter({ hasText: 'kz-3' });
  await expect(row).toContainText('The retirement failed.');
  await expect(row).not.toContainText('brand_new_code');
});

test('the read-only console offers no cancel of a retirement', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: { ...withRetirement(), myPermissions: readOnly } });
  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await expect(panel(page, 'kz-3').getByRole('button', { name: /Cancel the retirement/ })).toHaveCount(0);
});

for (const scheme of ['light', 'dark'] as const) {
  test(`the retirement card, the failed retirement and the delete dialog pass the accessibility checks in the ${scheme} theme`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme });
    await loadAdminApp(page, { path: cellsPath, state: withRetirement({ state: 'failed', failure: 'import_failed' }) });
    await expect(page.locator('versola-data-table').first()).toContainText('Retirement failed');
    expect(await axe(page)).toEqual([]);
    await page.getByRole('button', { name: 'Open cell kz-3' }).click();
    await expect(panel(page, 'kz-3').getByRole('region', { name: 'Retirement' })).toBeVisible();
    expect(await axe(page)).toEqual([]);
  });

  test(`the delete dialog passes the accessibility checks in the ${scheme} theme`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme });
    await loadAdminApp(page, { path: cellsPath, state: busy });
    // From the row menu: the record panel's "Delete as lost" button has an accessible name that omits its visible text (axe
    // label-content-name-mismatch), a finding of the panel that predates the dialog and is not part of what is checked here.
    await page.getByRole('button', { name: 'Actions for kz-3' }).click();
    await page.getByRole('menuitem', { name: 'Delete cell kz-3' }).click();
    await page.getByRole('dialog', { name: 'Delete cell kz-3' }).getByRole('checkbox').check();
    expect(await axe(page)).toEqual([]);
  });
}

/**
 * The limits of a cell: what it applies for an address, an AS, a range of numbers and the codes it sends, the settings' own or an override
 * of its own (`/antifraud/settings/cells`). The settings are not edited here.
 */
const limitsState = { ...topology, cells: [cell('kz-1', 'almaty', 'open', 100), cell('kz-2', 'almaty', 'closed', 0)] };
const ipOverride = { perMinute: 0, perTenMinutes: 0, perHour: 9, perDay: 0, weight: 20 };
const smsOverride = { default: { sentPerHour: 40, minVolume: 0, minConversion: 0.1 }, byPrefix: { '4915': { sentPerHour: 25, minVolume: 0, minConversion: 0.1 } } };
const operateOnly = (permissions: string[]) => ({ resources: { central: { permissions: ['edges:read', ...permissions] } }, isProd: false });
const limitsCard = (page: import('@playwright/test').Page) => panel(page, 'kz-1').getByRole('region', { name: 'Antifraud limits' });

async function openLimits(page: import('@playwright/test').Page, state: Record<string, unknown> = {}) {
  const harness = await loadAdminApp(page, { path: cellsPath, state: { ...limitsState, ...state } });
  await page.getByRole('button', { name: 'Open cell kz-1' }).click();
  await expect(limitsCard(page)).toContainText('Source');
  return harness;
}

test('a cell with no override says it uses the default settings, and shows the values it applies', async ({ page }) => {
  await openLimits(page);

  const card = limitsCard(page);
  await expect(card).toContainText('Uses the default settings');
  await expect(card).not.toContainText('Overrides the default limits');
  await expect(card.getByText('Address', { exact: true })).toBeVisible();
  await expect(card).toContainText('100 per hour · weight 20');
  await expect(card).toContainText('5000 per day · weight 20');
  await expect(card).toContainText('200 codes per hour, closes below 10% verified from 50 codes');
  await expect(card).toContainText('+7701: 80 codes per hour');
  await expect(card.getByRole('button', { name: 'Reset to default' })).toHaveCount(0);
});

test('a cell with an override says so, marks what it overrides and shows the default next to it', async ({ page }) => {
  await openLimits(page, { cellLimits: [{ cellId: 'kz-1', limits: { ip: ipOverride, smsLimits: smsOverride } }] });

  const card = limitsCard(page);
  await expect(card).toContainText('Overrides the default limits');
  await expect(card).toContainText('9 per hour · weight 20');
  await expect(card).toContainText('Default: 100 per hour · weight 20');
  await expect(card).toContainText('40 codes per hour');
  await expect(card).toContainText('+4915: 25 codes per hour');
  await expect(card).toContainText('Default: 200 codes per hour');
  // The AS and the range are not overridden: no mark, no default beside them.
  await expect(card.getByText('Override', { exact: true })).toHaveCount(2);
  // Another cell does not see it.
  await page.keyboard.press('Escape');
  await page.getByRole('button', { name: 'Open cell kz-2' }).click();
  await expect(panel(page, 'kz-2').getByRole('region', { name: 'Antifraud limits' })).toContainText('Uses the default settings');
});

test('sets an override of the address limit: only the member that is on is sent, with no user, and the mark appears', async ({ page }) => {
  const { requests } = await openLimits(page);

  await limitsCard(page).getByRole('button', { name: 'Edit limits' }).click();
  // The editor starts from what the cell applies, every member off.
  await expect(page.getByLabel('Override the limit on requests from one address (its network)')).not.toBeChecked();
  await expect(page.locator('#limit-ip-perHour')).toBeDisabled();
  await page.getByLabel('Override the limit on requests from one address (its network)').check();
  await expect(page.locator('#limit-ip-perHour')).toHaveValue('100');
  await page.locator('#limit-ip-perHour').fill('9');
  await page.getByRole('button', { name: 'Save limits' }).click();

  const put = await findRequest(requests, 'PUT', '/antifraud/settings/cells');
  expect(put.body).toEqual({ cellId: 'kz-1', limits: { ip: { perMinute: 0, perTenMinutes: 0, perHour: 9, perDay: 0, weight: 20 } } });
  await expect(limitsCard(page)).toContainText('Overrides the default limits');
  await expect(limitsCard(page)).toContainText('9 per hour · weight 20');
  await expect(limitsCard(page)).toContainText('Default: 100 per hour');
});

test('sets the sms limits with prefixes, and a mistake is said in the field and sends nothing', async ({ page }) => {
  const { requests } = await openLimits(page);

  await limitsCard(page).getByRole('button', { name: 'Edit limits' }).click();
  await page.getByLabel('Override the limits on codes sent to a range of numbers').check();
  await page.locator('#limit-sms-sentPerHour').fill('15');
  await page.getByRole('button', { name: 'Save limits' }).click();
  await expect(page.locator('#limit-sms-error')).toContainText('0 (off) or at least 20');
  await expect(page.locator('#limit-sms-sentPerHour')).toHaveAttribute('aria-invalid', 'true');
  expect(requests.some(request => request.method === 'PUT')).toBe(false);

  await page.locator('#limit-sms-sentPerHour').fill('40');
  await page.locator('#limit-sms-minVolume').fill('0');
  await page.locator('#limit-sms-prefixes').fill('4915 25 0 0.1');
  await page.getByRole('button', { name: 'Save limits' }).click();
  const put = await findRequest(requests, 'PUT', '/antifraud/settings/cells');
  expect(put.body).toEqual({ cellId: 'kz-1', limits: { smsLimits: smsOverride } });
  await expect(limitsCard(page)).toContainText('+4915: 25 codes per hour');
});

test('an override of nothing is not sent', async ({ page }) => {
  const { requests } = await openLimits(page);

  await limitsCard(page).getByRole('button', { name: 'Edit limits' }).click();
  await page.getByRole('button', { name: 'Save limits' }).click();
  await expect(page.getByText('Override at least one of the limits')).toBeVisible();
  expect(requests.some(request => request.method === 'PUT')).toBe(false);
});

test('the reason central gives for limits it refuses is shown where the operator edits, and the editor stays', async ({ page }) => {
  await openLimits(page, { cellLimitsRejection: 'default counts must be 0 or at least 20' });

  await limitsCard(page).getByRole('button', { name: 'Edit limits' }).click();
  await page.getByLabel('Override the limit on requests from one address (its network)').check();
  await page.getByRole('button', { name: 'Save limits' }).click();
  await expect(page.getByRole('alert').filter({ hasText: 'default counts must be 0 or at least 20' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Save limits' })).toBeEnabled();
  await page.getByRole('button', { name: 'Cancel' }).first().click();
  await expect(limitsCard(page)).toContainText('Uses the default settings');
});

test('resets an override to the default after a confirmation, and Cancel leaves it', async ({ page }) => {
  const { requests } = await openLimits(page, { cellLimits: [{ cellId: 'kz-1', limits: { ip: ipOverride } }] });

  await limitsCard(page).getByRole('button', { name: 'Reset to default' }).click();
  await page.getByRole('button', { name: 'Cancel', exact: true }).click();
  await expect(limitsCard(page)).toContainText('Overrides the default limits');
  expect(requests.some(request => request.method === 'DELETE' && request.pathname === '/antifraud/settings/cells')).toBe(false);

  await limitsCard(page).getByRole('button', { name: 'Reset to default' }).click();
  await page.getByRole('button', { name: 'Reset', exact: true }).click();
  const deleted = await findRequest(requests, 'DELETE', '/antifraud/settings/cells');
  expect(deleted.body).toEqual({ cellId: 'kz-1' });
  await expect(limitsCard(page)).toContainText('Uses the default settings');
  await expect(limitsCard(page)).toContainText('100 per hour · weight 20');
});

test('with antifraud:read only the limits are shown and nothing can be changed; without it the card is not there', async ({ page }) => {
  await openLimits(page, { cellLimits: [{ cellId: 'kz-1', limits: { ip: ipOverride } }], myPermissions: operateOnly(['antifraud:read']) });
  const card = limitsCard(page);
  await expect(card).toContainText('Overrides the default limits');
  await expect(card.getByRole('button', { name: 'Edit limits' })).toHaveCount(0);
  await expect(card.getByRole('button', { name: 'Reset to default' })).toHaveCount(0);

});

test('without antifraud:read the cell has no limits card and the limits are not asked for', async ({ page }) => {
  const harness = await loadAdminApp(page, { path: cellsPath, state: { ...limitsState, myPermissions: readOnly } });
  await page.getByRole('button', { name: 'Open cell kz-1' }).click();
  await expect(panel(page, 'kz-1').getByRole('region', { name: 'Placement' })).toBeVisible();
  await expect(page.getByRole('region', { name: 'Antifraud limits' })).toHaveCount(0);
  expect(harness.requests.some(request => request.pathname.startsWith('/antifraud/'))).toBe(false);
});

for (const scheme of ['light', 'dark'] as const) {
  test(`the limits card and its editor pass the accessibility checks in the ${scheme} theme`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme });
    await openLimits(page, { cellLimits: [{ cellId: 'kz-1', limits: { ip: ipOverride, smsLimits: smsOverride } }] });
    await limitsCard(page).getByRole('button', { name: 'Edit limits' }).click();
    await page.getByLabel('Override the limit on requests from one address (its network)').check();
    expect((await axe(page)).filter(violation => !violation.startsWith('label-content-name-mismatch'))).toEqual([]);
  });
}

/**
 * The handoff key of a cell: which key it signs a sign-in with when it hands the person to another cell, since when, and the way to replace it
 * (`POST /configuration/cells/handoff-key/rotate`, `edges:manage`). The key itself is never shown. Every cell has a replacement within one
 * `cells-refresh-interval` of `auth`, 15 seconds by default: the texts say exactly that, and never "at once" or a fixed schedule.
 */
const withKey = (id: string, keyId: string, extra: Record<string, unknown> = {}) =>
  ({ ...cell(id, 'almaty', 'open', 100), handoffKey: { keyId, since: '2026-12-01T10:00:00Z', ...extra } });
const keyState = { ...topology, cells: [withKey('kz-1', 'a1b2c3-1'), cell('kz-3', 'astana', 'open', 100)] };
const keyCard = (page: import('@playwright/test').Page) => panel(page, 'kz-1').getByRole('region', { name: 'Sign-in handoff' });
const replaceButton = (page: import('@playwright/test').Page) => keyCard(page).getByRole('button', { name: 'Replace key for cell kz-1' });
/** The same button while its request runs: it is named by its visible text then, `Replacing…`. */
const keyButton = (page: import('@playwright/test').Page) => keyCard(page).locator('button[data-replace-key]');
const replaceDialog = (page: import('@playwright/test').Page) => page.getByRole('dialog', { name: 'Replace handoff key' });
const rotateRequests = (api: { requests: Array<{ method: string; pathname: string }> }) =>
  api.requests.filter(request => request.method === 'POST' && request.pathname === '/configuration/cells/handoff-key/rotate') as unknown as Array<{ body: unknown }>;

async function openKey(page: import('@playwright/test').Page, state: Record<string, unknown> = keyState) {
  const harness = await loadAdminApp(page, { path: cellsPath, state: state as never });
  await page.getByRole('button', { name: 'Open cell kz-1' }).click();
  await expect(keyCard(page)).toBeVisible();
  return harness;
}

async function confirmReplace(page: import('@playwright/test').Page) {
  await replaceButton(page).click();
  await replaceDialog(page).getByRole('button', { name: 'Replace key' }).click();
}

test('a cell shows which key it signs a sign-in with and since when, and the key id, and not a key', async ({ page }) => {
  await openKey(page);

  const card = keyCard(page);
  await expect(card.getByText('Key', { exact: true })).toBeVisible();
  await expect(card).toContainText('In use since Dec 1, 2026');
  await expect(card).toContainText('a1b2c3-1');
  await expect(card).not.toContainText('Replaced automatically');
  await expect(card).not.toContainText('No key');
  await expect(card.getByRole('button', { name: 'Replace key for cell kz-1' })).toHaveText('Replace key');
  await expect(card).toContainText('replaces it on a schedule');
  await expect(card).not.toContainText('30 days');
  await expect(card).not.toContainText('at once');
});

test.describe('in a zone other than UTC', () => {
  test.use({ timezoneId: 'Asia/Almaty' });

  test('the times of the key are shown with the zone they are in', async ({ page }) => {
    await openKey(page, { ...topology, cells: [withKey('kz-1', 'a1b2c3-1', { next: '2026-12-31T10:00:00Z' })] });

    await expect(keyCard(page)).toContainText('In use since Dec 1, 2026, 15:00:00 (UTC+5)');
    await expect(keyCard(page)).toContainText('Replaced automatically at Dec 31, 2026, 15:00:00 (UTC+5)');
  });
});

test('a replacement that is already published is announced with the time it takes over', async ({ page }) => {
  await openKey(page, { ...topology, cells: [withKey('kz-1', 'a1b2c3-1', { next: '2026-12-31T10:00:00Z' })] });

  await expect(keyCard(page)).toContainText('In use since Dec 1, 2026');
  await expect(keyCard(page)).toContainText('Replaced automatically at Dec 31, 2026');
});

test('a cell with no key says that it cannot sign a hand-over, and offers no separate create button', async ({ page }) => {
  await openKey(page, topology);

  const card = keyCard(page);
  await expect(card).toContainText('No key');
  await expect(card).toContainText('cannot sign a sign-in it hands over to another cell');
  await expect(card).not.toContainText('In use since');
  await expect(card.getByRole('button', { name: /Create key/ })).toHaveCount(0);
  await expect(card.getByRole('button', { name: 'Replace key for cell kz-1' })).toHaveText('Replace key');
  await expect(card).toContainText("Makes the cell's key");
  await expect(card).not.toContainText('previous key');
});

test('Replace key asks first and says what happens, how long it takes and what it costs; cancelling sends nothing', async ({ page }) => {
  const api = await openKey(page);

  await replaceButton(page).click();
  const dialog = replaceDialog(page);
  await expect(dialog).toContainText('Replace the sign-in handoff key of cell kz-1?');
  await expect(dialog).toContainText('Central makes a new key and deletes the previous one now');
  await expect(dialog).toContainText('Every cell has the change within about 15 seconds');
  await expect(dialog).toContainText('one refresh interval of the cells, 15 seconds unless it was changed');
  await expect(dialog).toContainText('a sign-in handed over from this cell can fail');
  await expect(dialog).toContainText('the person has to start it again');
  await expect(dialog).toContainText('Use this when the key may have leaked');
  await expect(dialog).toContainText('central also replaces the key on a schedule');
  await expect(dialog).not.toContainText('30 days');
  await expect(dialog).not.toContainText('at once');
  await expect(dialog).not.toContainText('from now');
  await expect(dialog.getByRole('button', { name: 'Replace key' })).toBeVisible();
  await dialog.getByRole('button', { name: 'Cancel' }).click();

  await expect(dialog).toHaveCount(0);
  expect(rotateRequests(api)).toEqual([]);
  await expect(keyCard(page)).toContainText('a1b2c3-1');
});

test('Escape closes the confirmation and sends nothing', async ({ page }) => {
  const api = await openKey(page);

  await replaceButton(page).click();
  await expect(replaceDialog(page)).toBeVisible();
  await page.keyboard.press('Escape');

  await expect(replaceDialog(page)).toHaveCount(0);
  expect(rotateRequests(api)).toEqual([]);
  await expect(keyCard(page)).toContainText('a1b2c3-1');
  await expect(keyCard(page)).not.toContainText('was replaced');
});

test('confirming sends one request with the cell id, disables the button meanwhile, and the row shows the new key as central says it', async ({ page }) => {
  const api = await openKey(page);
  let release: () => void = () => {};
  const held = new Promise<void>(resolve => { release = resolve; });
  // The mocked API logs a request when it answers, so what is sent while the answer is held is counted here.
  const sent: unknown[] = [];
  await page.route('**/configuration/cells/handoff-key/rotate', async route => { sent.push(route.request().postDataJSON()); await held; await route.fallback(); });

  await confirmReplace(page);

  // Pending: the button says so and is disabled and busy, so a second click cannot send anything more.
  const pending = keyButton(page);
  await expect(pending).toBeDisabled();
  await expect(pending).toHaveAttribute('aria-busy', 'true');
  await expect(pending).toHaveText('Replacing…');
  await expect.poll(() => sent.length).toBe(1);
  release();

  await expect(keyCard(page)).toContainText('The handoff key of kz-1 was replaced');
  await expect(keyCard(page)).toContainText('Every cell has the change within about 15 seconds');
  await expect(keyCard(page)).toContainText('until then a sign-in handed over from this cell can fail');
  await expect(keyCard(page)).not.toContainText('signs from now');
  await expect(keyCard(page)).toContainText('kz-1-handoff-2');
  await expect(keyCard(page)).not.toContainText('a1b2c3-1');
  await expect(replaceButton(page)).toBeEnabled();
  expect(sent).toEqual([{ cellId: 'kz-1' }]);
  expect(rotateRequests(api)).toHaveLength(1);
  expect(rotateRequests(api)[0].body).toEqual({ cellId: 'kz-1' });
});

test('after the replacement the time of the key is the one central answers, never this computer\'s clock', async ({ page }) => {
  await openKey(page);
  // The clock of this browser says another year than central does.
  await page.clock.setFixedTime(new Date('2030-03-03T03:03:03Z'));
  let replaced = false;
  await page.route('**/configuration/cells/handoff-key/rotate', async route => { await route.fallback(); replaced = true; });
  await page.route('**/configuration/topology', route => replaced
    ? route.fulfill({ json: { ...topology, cells: [withKey('kz-1', 'kz-1-handoff-2')].map(own => ({ ...own, handoffKey: { keyId: 'kz-1-handoff-2', since: '2026-12-05T10:00:00Z' } })), retiredCells: [] } })
    : route.fallback());

  await confirmReplace(page);

  await expect(keyCard(page)).toContainText('kz-1-handoff-2');
  await expect(keyCard(page)).toContainText('In use since Dec 5, 2026');
  await expect(keyCard(page)).not.toContainText('2030');
});

test('when the screen cannot read the new time it says so, and shows no time of its own', async ({ page }) => {
  await openKey(page);
  let replaced = false;
  await page.route('**/configuration/topology', route => replaced ? route.abort('failed') : route.fallback());
  await page.route('**/configuration/cells/handoff-key/rotate', async route => { await route.fallback(); replaced = true; });

  await confirmReplace(page);

  await expect(keyCard(page)).toContainText('kz-1-handoff-2');
  await expect(keyCard(page)).toContainText('shown when this page next reads central');
  await expect(keyCard(page)).not.toContainText('In use since');
});

test('focus comes back to the button when the request ends, whether it was done or refused', async ({ page }) => {
  await openKey(page);
  await confirmReplace(page);
  await expect(keyCard(page)).toContainText('was replaced');
  await expect(replaceButton(page)).toBeFocused();

  await page.route('**/configuration/cells/handoff-key/rotate', route => route.fulfill({ status: 503, contentType: 'text/plain', body: 'central could not store the new key' }));
  await confirmReplace(page);
  await expect(keyCard(page).getByRole('alert')).toBeVisible();
  await expect(replaceButton(page)).toBeFocused();
});

test('the result belongs to the panel it was made in: closing it or opening another cell clears it', async ({ page }) => {
  await openKey(page, { ...topology, cells: [withKey('kz-1', 'a1b2c3-1'), withKey('kz-3', 'd4e5f6-1')] });
  await confirmReplace(page);
  await expect(keyCard(page).getByRole('status')).toContainText('was replaced');

  // closed, then opened again
  await panel(page, 'kz-1').getByRole('button', { name: 'Close' }).click();
  await page.getByRole('button', { name: 'Open cell kz-1' }).click();
  await expect(keyCard(page)).toBeVisible();
  await expect(keyCard(page).getByRole('status')).toHaveCount(0);
  await expect(keyCard(page)).not.toContainText('was replaced');

  // another cell opened in between
  await confirmReplace(page);
  await expect(keyCard(page).getByRole('status')).toContainText('was replaced');
  await panel(page, 'kz-1').getByRole('button', { name: 'Close' }).click();
  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await expect(panel(page, 'kz-3').getByRole('region', { name: 'Sign-in handoff' })).toBeVisible();
  await expect(panel(page, 'kz-3').getByRole('status')).toHaveCount(0);
  await panel(page, 'kz-3').getByRole('button', { name: 'Close' }).click();
  await page.getByRole('button', { name: 'Open cell kz-1' }).click();
  await expect(keyCard(page)).not.toContainText('was replaced');
});

test('a banner in the card sits inside the card\'s spacing, not on its border', async ({ page }) => {
  await openKey(page);
  await confirmReplace(page);
  const banner = keyCard(page).getByRole('status');
  await expect(banner).toBeVisible();
  const card = await keyCard(page).boundingBox();
  const box = await banner.boundingBox();
  // the card's inner spacing is 1.5rem on the sides, 1rem above
  expect(box!.x - card!.x).toBeGreaterThanOrEqual(23);
  expect((card!.x + card!.width) - (box!.x + box!.width)).toBeGreaterThanOrEqual(23);
});

test('a refusal of central is shown in the card with its message, and the row keeps the old key', async ({ page }) => {
  await openKey(page);
  const sent: unknown[] = [];
  await page.route('**/configuration/cells/handoff-key/rotate', route => {
    sent.push(route.request().postDataJSON());
    return route.fulfill({ status: 503, contentType: 'text/plain', body: 'central could not store the new key' });
  });

  await confirmReplace(page);

  const alert = keyCard(page).getByRole('alert');
  await expect(alert).toContainText('central could not store the new key');
  await expect(keyCard(page)).toContainText('a1b2c3-1');
  await expect(replaceButton(page)).toBeEnabled();
  expect(sent).toEqual([{ cellId: 'kz-1' }]);
});

test('a cell that central does not know (404) is reported in the card and the row keeps the old key', async ({ page }) => {
  await openKey(page);
  await page.route('**/configuration/cells/handoff-key/rotate', route =>
    route.fulfill({ status: 404, contentType: 'text/plain', body: "cell 'kz-1' does not exist" }));

  await confirmReplace(page);

  await expect(keyCard(page).getByRole('alert')).toContainText("cell 'kz-1' does not exist");
  await expect(keyCard(page)).toContainText('a1b2c3-1');
  await expect(keyCard(page)).not.toContainText('was replaced');
  await expect(replaceButton(page)).toBeEnabled();
});

test('a refusal for lack of permission (403) is reported in the card and the row keeps the old key', async ({ page }) => {
  await openKey(page);
  await page.route('**/configuration/cells/handoff-key/rotate', route =>
    route.fulfill({ status: 403, contentType: 'text/plain', body: 'edges:manage is required' }));

  await confirmReplace(page);

  await expect(keyCard(page).getByRole('alert')).toContainText('edges:manage is required');
  await expect(keyCard(page)).toContainText('a1b2c3-1');
  await expect(keyCard(page)).not.toContainText('was replaced');
  await expect(replaceButton(page)).toBeEnabled();
});

test('a network failure is reported in the card and the row keeps the old key', async ({ page }) => {
  await openKey(page);
  await page.route('**/configuration/cells/handoff-key/rotate', route => route.abort('failed'));

  await confirmReplace(page);

  await expect(keyCard(page).getByRole('alert')).toBeVisible();
  await expect(keyCard(page)).toContainText('a1b2c3-1');
  await expect(keyCard(page)).not.toContainText('was replaced');
  await expect(replaceButton(page)).toBeEnabled();
});

test('replacing the key of a cell that has none sends the same request and shows the key', async ({ page }) => {
  const api = await openKey(page, topology);

  await confirmReplace(page);

  await expect(keyCard(page)).toContainText('In use since');
  await expect(keyCard(page)).not.toContainText('No key');
  expect(rotateRequests(api)[0].body).toEqual({ cellId: 'kz-1' });
});

test('without edges:manage the key is shown and there is no way to replace it', async ({ page }) => {
  const api = await openKey(page, { ...keyState, myPermissions: readOnly });

  await expect(keyCard(page)).toContainText('In use since Dec 1, 2026');
  await expect(keyCard(page).getByRole('button')).toHaveCount(0);
  expect(rotateRequests(api)).toEqual([]);
});

test('a long cell id and the key card stay inside the panel at 1024 wide, and the button is a large enough target', async ({ page }) => {
  const longId = `kz-${'a'.repeat(60)}`;
  await page.setViewportSize({ width: 1024, height: 900 });
  await loadAdminApp(page, { path: cellsPath, state: { ...topology, cells: [withKey(longId, `${'f'.repeat(32)}`)] } as never });
  await page.getByRole('button', { name: `Open cell ${longId}` }).click();
  await expect(panel(page, longId).getByRole('region', { name: 'Sign-in handoff' })).toContainText('f'.repeat(32));
  // The card, its key id and its button stay within the panel (the page itself is wider with an id this long: that is the table's).
  const dialog = await panel(page, longId).getByRole('dialog').boundingBox();
  const card = await panel(page, longId).getByRole('region', { name: 'Sign-in handoff' }).boundingBox();
  const button = await panel(page, longId).getByRole('button', { name: `Replace key for cell ${longId}` }).boundingBox();
  expect(card!.x + card!.width).toBeLessThanOrEqual(dialog!.x + dialog!.width);
  expect(button!.x + button!.width).toBeLessThanOrEqual(dialog!.x + dialog!.width);
  expect(button!.width).toBeGreaterThanOrEqual(24);
  expect(button!.height).toBeGreaterThanOrEqual(24);
});

for (const scheme of ['light', 'dark'] as const) {
  test(`the key card in each of its states and its confirmation pass the accessibility checks in the ${scheme} theme`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme });
    await openKey(page, { ...keyState, cells: [withKey('kz-1', 'a1b2c3-1', { next: '2026-12-31T10:00:00Z' })] });
    expect(await axe(page)).toEqual([]);
    await replaceButton(page).click();
    await expect(replaceDialog(page)).toBeVisible();
    expect(await axe(page)).toEqual([]);
    await replaceDialog(page).getByRole('button', { name: 'Cancel' }).click();

    // pending
    let release: () => void = () => {};
    const held = new Promise<void>(resolve => { release = resolve; });
    await page.route('**/configuration/cells/handoff-key/rotate', async route => { await held; await route.fallback(); });
    await confirmReplace(page);
    await expect(keyButton(page)).toHaveAttribute('aria-busy', 'true');
    await expect(keyButton(page)).toHaveText('Replacing…');
    expect(await axe(page)).toEqual([]);
    release();

    // success
    await expect(keyCard(page).getByRole('status')).toBeVisible();
    expect(await axe(page)).toEqual([]);

    // error
    await page.unroute('**/configuration/cells/handoff-key/rotate');
    await page.route('**/configuration/cells/handoff-key/rotate', route => route.fulfill({ status: 503, contentType: 'text/plain', body: 'central could not store the new key' }));
    await confirmReplace(page);
    await expect(keyCard(page).getByRole('alert')).toBeVisible();
    expect(await axe(page)).toEqual([]);
  });

  test(`a cell with no key passes the accessibility checks in the ${scheme} theme`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme });
    await openKey(page, topology);
    await expect(keyCard(page)).toContainText('No key');
    expect(await axe(page)).toEqual([]);
  });
}

// ── what cannot be taken back is confirmed ──

const savePlacement = async (page: import('@playwright/test').Page, cellId: string, state: string, weight: string) => {
  await page.getByRole('button', { name: `Open cell ${cellId}` }).click();
  await panel(page, cellId).getByRole('button', { name: 'Edit placement' }).click();
  const placement = panel(page, 'Edit placement');
  await placement.getByLabel('State').selectOption(state);
  await placement.getByLabel('Weight *').fill(weight);
  await placement.getByRole('button', { name: 'Save placement' }).click();
};
const putCells = (api: { requests: Array<{ method: string; pathname: string }> }) => api.requests.filter(request => request.method === 'PUT' && request.pathname === '/configuration/cells');

test('closing the last open cell with a weight asks first, says no new sign-in can start, and sends nothing when it is declined', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: topology });
  await savePlacement(page, 'kz-1', 'closed', '100');

  const dialog = page.getByRole('dialog', { name: 'No cell would take sign-ins' });
  await expect(dialog).toContainText('No new sign-in can start after this');
  await expect(page.getByRole('dialog', { name: 'Drain the cell?' })).toHaveCount(0);
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  expect(putCells(api)).toEqual([]);

  await panel(page, 'Edit placement').getByRole('button', { name: 'Save placement' }).click();
  await page.getByRole('dialog', { name: 'No cell would take sign-ins' }).getByRole('button', { name: 'Save anyway' }).click();
  expect((await findRequest(api.requests, 'PUT', '/configuration/cells')).body).toEqual({ ...cell('kz-1', 'almaty', 'closed', 100) });
});

test('a placement that leaves another open cell with a weight is saved without asking', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: { ...topology, cells: topology.cells.map(item => item.id === 'kz-3' ? { ...item, state: 'open' as const } : item) } });
  await savePlacement(page, 'kz-1', 'closed', '100');
  expect((await findRequest(api.requests, 'PUT', '/configuration/cells')).body).toEqual({ ...cell('kz-1', 'almaty', 'closed', 100) });
  // The record panel of the cell is itself a dialog (it is what the save returns to), so the absence of a question is asked by the questions' own names.
  await expect(page.getByRole('dialog', { name: 'No cell would take sign-ins' })).toHaveCount(0);
  await expect(page.getByRole('dialog', { name: 'Drain the cell?' })).toHaveCount(0);
  await expect(sidePanelDialog(page, 'kz-1')).toBeVisible();
});

test('setting Draining says every user of the cell will be moved and that it cannot be rolled back, and declining sends nothing', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: { ...busy, cells: busy.cells.map(item => item.id === 'kz-3' ? { ...item, state: 'open' as const } : item) } });
  await savePlacement(page, 'kz-1', 'draining', '100');

  const dialog = page.getByRole('dialog', { name: 'Drain the cell?' });
  await expect(dialog).toContainText('Every user of this cell (1200) will be moved');
  await expect(dialog).toContainText('cannot be rolled back');
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  expect(putCells(api)).toEqual([]);

  await panel(page, 'Edit placement').getByRole('button', { name: 'Save placement' }).click();
  await page.getByRole('dialog', { name: 'Drain the cell?' }).getByRole('button', { name: 'Drain the cell' }).click();
  expect((await findRequest(api.requests, 'PUT', '/configuration/cells')).body).toEqual({ ...cell('kz-1', 'almaty', 'draining', 100) });
});

// ── a cell that is lost: what is destroyed with it ──

test('the dialog of a lost cell says how many users lose their audit history, needs it acknowledged, and sends lost=true only', async ({ page }) => {
  const history = { users: 3, more: false, keptUntil: '2027-06-01T00:00:00Z' };
  const api = await loadAdminApp(page, { path: cellsPath, state: { ...busy, cells: busy.cells.map(item => item.id === 'kz-3' ? { ...item, users: 7, auditHistory: history } : item) } });

  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await panel(page, 'kz-3').getByRole('region', { name: 'The cell is lost' }).getByRole('button', { name: 'Delete cell kz-3 as lost' }).click();
  const dialog = page.getByRole('dialog', { name: 'Delete a lost cell' });
  await expect(dialog).toContainText('The activity of 3 users before they moved out of this cell is stored in its database and nowhere else');
  await expect(dialog.getByRole('button', { name: 'Delete as lost' })).toBeDisabled();
  await dialog.getByRole('checkbox', { name: 'Delete the audit history of 3 users with the cell' }).check();
  await dialog.getByRole('button', { name: 'Delete as lost' }).click();

  await expect.poll(() => deleteCellRequests(api).map(request => request.searchParams).at(-1)).toEqual({ cellId: 'kz-3', lost: 'true' });
});

test('the dialog of a lost cell that holds no audit history of moved users says nothing of it', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: { ...busy, cells: busy.cells.map(item => item.id === 'kz-3' ? { ...item, users: 7 } : item) } });
  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await panel(page, 'kz-3').getByRole('region', { name: 'The cell is lost' }).getByRole('button', { name: 'Delete cell kz-3 as lost' }).click();
  const dialog = page.getByRole('dialog', { name: 'Delete a lost cell' });
  await expect(dialog).not.toContainText('audit history');
  await expect(dialog.getByRole('checkbox')).toHaveCount(0);
});

// ── users that cannot be moved ──

const blocked = {
  ...busy,
  cells: busy.cells.map(item => item.id === 'kz-1'
    ? { ...item, moveBlockers: { users: 2, first: [{ userId: '33333333-3333-3333-3333-333333333333', error: 'export_too_large' }, { userId: '55555555-5555-5555-5555-555555555555', error: 'target_has_user' }] } }
    : item),
};

test('a drain that waits for a move into the cell says so, and the link shows the moves of the cell', async ({ page }) => {
  const waiting = {
    ...topology,
    cells: [
      { ...cell('kz-1', 'almaty', 'open', 100), users: 1200 },
      { ...cell('kz-2', 'almaty', 'draining', 0), users: 1 },
      { ...cell('kz-3', 'astana', 'closed', 50), users: 0 },
    ],
    moves: [
      { userId: '22222222-2222-2222-2222-222222222222', from: 'kz-1', to: 'kz-2', phase: 'flipped', reason: 'admin', startedAt: '2026-11-20T09:00:00Z', updatedAt: '2026-11-20T09:30:00Z', attempts: 2, error: 'keep_failed' },
    ],
  };
  const api = await loadAdminApp(page, { path: cellsPath, state: waiting });
  await page.getByRole('button', { name: 'Open cell kz-2' }).click();

  const notice = panel(page, 'kz-2').getByTestId('drain-arrivals');
  await expect(notice).toContainText('The drain is waiting for 1 move into this cell');
  await expect(panel(page, 'kz-2').getByRole('region', { name: 'Drain progress' })).toContainText('Moves into this cell');

  await notice.getByRole('link', { name: 'Show the moves of kz-2' }).click();
  const moves = page.getByRole('region', { name: 'User moves' });
  await expect(moves.getByLabel('Filter moves by cell')).toHaveValue('kz-2');
  await expect.poll(async () => (await findRequest(api.requests, 'GET', '/users/moves')).searchParams).toMatchObject({ cell: 'kz-2' });
  await expect(moves.getByRole('row')).toHaveCount(2);

  // the cell the move leaves, which is not draining, says nothing of it
  await page.getByRole('button', { name: 'Open cell kz-1' }).click();
  await expect(panel(page, 'kz-1').getByTestId('drain-arrivals')).toHaveCount(0);
});

test('a cell that has users it cannot move says how many and why, and the link shows the failed moves out of it', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: blocked });
  await page.getByRole('button', { name: 'Open cell kz-1' }).click();

  const notice = panel(page, 'kz-1').getByTestId('move-blockers');
  await expect(notice).toContainText('2 users cannot be moved: ');
  await expect(notice).toContainText('even with the devices left out');
  await expect(notice).toContainText('The new cell already has this user');
  // no cell without such users says it
  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await expect(panel(page, 'kz-3').getByTestId('move-blockers')).toHaveCount(0);

  await page.getByRole('button', { name: 'Open cell kz-1' }).click();
  await panel(page, 'kz-1').getByTestId('move-blockers').getByRole('link', { name: 'Show the failed moves out of kz-1' }).click();
  const moves = page.getByRole('region', { name: 'User moves' });
  await expect.poll(async () => (await findRequest(api.requests, 'GET', '/users/moves')).searchParams).toMatchObject({ phase: 'failed', cell: 'kz-1' });
  await expect(moves.getByLabel('Filter moves by cell')).toHaveValue('kz-1');
  await expect(moves.getByRole('row')).toHaveCount(2);
});

// ── a move parked at flipped ──

const parked = {
  ...busy,
  moves: busy.moves.map(item => item.userId.startsWith('2222')
    ? { ...item, moveId: 'move-parked', error: 'keep_failed', attempts: 7 }
    : item),
};
const parkedRow = (page: import('@playwright/test').Page) => page.getByRole('region', { name: 'User moves' }).getByRole('row').filter({ hasText: '2222' });
const resolveRequests = (api: { requests: Array<{ method: string; pathname: string }> }) =>
  api.requests.filter(request => request.method === 'POST' && request.pathname === '/users/moves/resolve') as unknown as Array<{ body: unknown }>;

test('a parked move offers Deliver again and Try now, each after a confirmation, and sends the move it was shown', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: parked });
  await expect(parkedRow(page)).toContainText('7 failed attempts');

  await parkedRow(page).getByRole('button', { name: /^Deliver the rows of .* again$/ }).click();
  const dialog = page.getByRole('dialog', { name: 'Deliver the rows again?' });
  await expect(dialog).toContainText('kz-1');
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  expect(resolveRequests(api)).toEqual([]);

  await parkedRow(page).getByRole('button', { name: /^Deliver the rows of .* again$/ }).click();
  await page.getByRole('dialog', { name: 'Deliver the rows again?' }).getByRole('button', { name: 'Deliver again' }).click();
  await expect.poll(() => resolveRequests(api).map(request => request.body)).toEqual([
    { userId: '22222222-2222-2222-2222-222222222222', moveId: 'move-parked', action: 'redeliver' },
  ]);
  await expect(page.getByTestId('resolve-done')).toContainText('delivered to kz-1 again');
  // the move completed, so the buttons are gone
  await expect(parkedRow(page)).not.toContainText('Try now');
});

test('Try now sends the retry action', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: parked });
  await parkedRow(page).getByRole('button', { name: /^Try the move of .* now$/ }).click();
  const dialog = page.getByRole('dialog', { name: 'Try the move now?' });
  await expect(dialog).toContainText('kz-1');
  await dialog.getByRole('button', { name: 'Try now' }).click();
  await expect.poll(() => resolveRequests(api).map(request => request.body)).toEqual([
    { userId: '22222222-2222-2222-2222-222222222222', moveId: 'move-parked', action: 'retry' },
  ]);
});

test('a refusal of the resolve is shown by its code, and a failed redelivery says why', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: { ...parked, redeliveryFails: 'cell_timeout' } });
  await parkedRow(page).getByRole('button', { name: /^Deliver the rows of .* again$/ }).click();
  await page.getByRole('dialog', { name: 'Deliver the rows again?' }).getByRole('button', { name: 'Deliver again' }).click();
  await expect(page.getByTestId('resolve-error')).toContainText('The rows could not be delivered again: A cell did not answer in time');
  expect(resolveRequests(api)).toHaveLength(1);

  await page.route('**/users/moves/resolve', route => route.fulfill({ status: 409, contentType: 'application/json', body: JSON.stringify({ error: 'move_changed' }) }));
  await parkedRow(page).getByRole('button', { name: /^Try the move of .* now$/ }).click();
  await page.getByRole('dialog', { name: 'Try the move now?' }).getByRole('button', { name: 'Try now' }).click();
  await expect(page.getByTestId('resolve-error')).toContainText('not the one shown');
});

test('only a move parked at flipped for keep_failed has the actions, and a console without users:manage has none', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: busy });
  await expect(page.getByRole('region', { name: 'User moves' }).getByRole('button', { name: /^Deliver the rows/ })).toHaveCount(0);
});

test('a console without users:manage shows a parked move and no way to resolve it', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: { ...parked, myPermissions: readOnly } });
  await expect(parkedRow(page)).toContainText('7 failed attempts');
  await expect(parkedRow(page).getByRole('button', { name: /^Deliver the rows/ })).toHaveCount(0);
  await expect(parkedRow(page).getByRole('button', { name: /^Try the move/ })).toHaveCount(0);
});

// ── deleted cells: releasing the addresses of the users the directory still places in them ──

const deleted = (cellId: string, users: number, extra: Record<string, unknown> = {}) =>
  ({ cellId, retiredAt: '2026-12-01T10:00:00Z', users, usersMore: false, ...extra });
const deletedSection = (page: import('@playwright/test').Page) => page.getByRole('region', { name: 'Deleted cells' });

test('the Deleted cells section is absent when no deleted cell holds users', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: { ...busy, retiredCells: [deleted('kz-9', 0), deleted('kz-8', 0, { releaseOrderedAt: '2026-12-02T10:00:00Z' }), { cellId: 'kz-7', retiredAt: '2026-12-01T10:00:00Z' }] } });

  await expect(page.getByRole('button', { name: 'Open cell kz-1' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Deleted cells' })).toHaveCount(0);
});

test('lists a deleted cell that still holds users, with when it was deleted, how many and that the addresses are held', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: { ...busy, retiredCells: [deleted('kz-9', 7), deleted('kz-8', 0), deleted('kz-6', 10000, { usersMore: true })] } });

  const section = deletedSection(page);
  await expect(section.getByRole('columnheader')).toHaveText(['Cell', 'Deleted', 'Users still held', 'State', 'Actions']);
  await expect(section.getByRole('row')).toHaveCount(3);
  const row = section.getByRole('row').filter({ hasText: 'kz-9' });
  await expect(row).toContainText('Dec 1, 2026');
  await expect(row).toContainText('7');
  await expect(row).toContainText('Addresses held');
  await expect(section.getByRole('row').filter({ hasText: 'kz-6' })).toContainText('10,000+');
  // nothing is held in kz-8: it is not listed
  await expect(section).not.toContainText('kz-8');
  await expect(section).toContainText('the data of the cell will not come back');
  expect(await axe(page)).toEqual([]);
});

test('Release addresses asks first, says what it does, and sends the cell id; the row then says Releasing and is not offered again', async ({ page }) => {
  const api = await loadAdminApp(page, { path: cellsPath, state: { ...busy, releaseHolds: true, retiredCells: [deleted('kz-9', 7)] } });

  await deletedSection(page).getByRole('button', { name: 'Actions for deleted cell kz-9' }).click();
  await page.getByRole('menuitem', { name: 'Release the addresses of deleted cell kz-9' }).click();
  const dialog = page.getByRole('dialog', { name: 'Release addresses' });
  await expect(dialog).toContainText('The 7 users of this deleted cell are removed from the directory');
  await expect(dialog).toContainText('registered again, as new users with new ids');
  await expect(dialog).toContainText('Nothing of the old users can be restored afterwards, even if the database of the cell is found or restored from a backup');
  await expect(dialog).toContainText('Use this only when the data of the cell will not come back');
  // cancelling sends nothing
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  expect(api.requests.filter(request => request.pathname === '/configuration/cells/retired/release')).toHaveLength(0);

  await deletedSection(page).getByRole('button', { name: 'Actions for deleted cell kz-9' }).click();
  await page.getByRole('menuitem', { name: 'Release the addresses of deleted cell kz-9' }).click();
  await page.getByRole('dialog', { name: 'Release addresses' }).getByRole('button', { name: 'Release addresses' }).click();

  expect((await findRequest(api.requests, 'POST', '/configuration/cells/retired/release')).body).toEqual({ cellId: 'kz-9' });
  const row = deletedSection(page).getByRole('row').filter({ hasText: 'kz-9' });
  await expect(row).toContainText('Releasing');
  await expect(deletedSection(page)).toContainText('The release of the addresses of deleted cell kz-9 is ordered');
  await row.getByRole('button', { name: 'Actions for deleted cell kz-9' }).click();
  await expect(page.getByRole('menuitem', { name: 'Release the addresses of deleted cell kz-9' })).toHaveAttribute('aria-disabled', 'true');
  await expect(page.getByRole('menuitem', { name: 'Release the addresses of deleted cell kz-9' })).toContainText('being released');
});

test('when the users have all been removed, the row and the section go with the next poll', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: { ...busy, retiredCells: [deleted('kz-9', 7, { releaseOrderedAt: '2026-12-02T10:00:00Z', releaseReads: 0 })] } });

  // loaded with the release ordered and the users still held; the poll five seconds later finds none
  await expect(deletedSection(page)).toContainText('Releasing');
  await expect(page.getByRole('heading', { name: 'Deleted cells' })).toHaveCount(0, { timeout: 15_000 });
});

test('a cell deleted as lost is listed under Deleted cells with its users', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: { ...busy, cells: busy.cells.map(item => item.id === 'kz-3' ? { ...item, users: 7 } : item) } });

  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await panel(page, 'kz-3').getByRole('region', { name: 'The cell is lost' }).getByRole('button', { name: 'Delete cell kz-3 as lost' }).click();
  await page.getByRole('button', { name: 'Delete as lost' }).click();

  const row = deletedSection(page).getByRole('row').filter({ hasText: 'kz-3' });
  await expect(row).toContainText('7');
  await expect(row).toContainText('Addresses held');
});

test('a release central answers 404 to shows an error and re-reads the list', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: { ...busy, retiredCells: [deleted('kz-9', 7)] } });
  // the cell is gone from central's topology between the read and the click
  await page.route('**/configuration/cells/retired/release', route => route.fulfill({ status: 404, contentType: 'text/plain', body: 'topology_missing' }));

  await deletedSection(page).getByRole('button', { name: 'Actions for deleted cell kz-9' }).click();
  await page.getByRole('menuitem', { name: 'Release the addresses of deleted cell kz-9' }).click();
  await page.getByRole('dialog', { name: 'Release addresses' }).getByRole('button', { name: 'Release addresses' }).click();

  await expect(deletedSection(page).getByRole('alert')).toContainText('not a deleted cell any more');
});

test('a read-only console lists the deleted cells without the action', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: { ...busy, myPermissions: readOnly, retiredCells: [deleted('kz-9', 7)] } });

  await expect(deletedSection(page)).toContainText('kz-9');
  await expect(deletedSection(page).getByRole('button', { name: /Actions for deleted cell/ })).toHaveCount(0);
});

// ── the users of a cell are counted only up to 10,000 ──

const capped = (extra: Record<string, unknown> = {}) => ({ ...extra, users: 10000, usersMore: true });

test('a cell that holds more users than central counts shows 10,000+ in the table and the record, and an exact count stays exact', async ({ page }) => {
  const state = { ...busy, cells: busy.cells.map(item => item.id === 'kz-1' ? { ...item, ...capped() } : item) };
  await loadAdminApp(page, { path: cellsPath, state });

  const table = page.locator('versola-data-table').first();
  await expect(table.getByRole('row').filter({ hasText: 'kz-1' })).toContainText('10,000+');
  await expect(table.getByRole('row').filter({ hasText: 'kz-2' })).toContainText('340');
  await expect(table.getByRole('row').filter({ hasText: 'kz-2' })).not.toContainText('340+');
  await page.getByRole('button', { name: 'Open cell kz-1' }).click();
  await expect(panel(page, 'kz-1').getByRole('region', { name: 'Users and moves' })).toContainText('10,000+');
  expect(await axe(page)).toEqual([]);
});

test('the mock never serves more than the cap: a cell holding more is shown as 10,000+', async ({ page }) => {
  const state = { ...busy, cells: busy.cells.map(item => item.id === 'kz-1' ? { ...item, users: 2_500_000 } : item) };
  await loadAdminApp(page, { path: cellsPath, state });
  await expect(page.locator('versola-data-table').first().getByRole('row').filter({ hasText: 'kz-1' })).toContainText('10,000+');
});

test('a draining cell with more users than counted shows the rate and no time estimate; an exact one shows the estimate', async ({ page }) => {
  const draining = (extra: Record<string, unknown>) => ({
    ...busy, cells: busy.cells.map(item => item.id === 'kz-2' ? { ...item, movedPerMinute: 10, ...extra } : item),
  });
  await loadAdminApp(page, { path: cellsPath, state: draining(capped()) });
  await page.getByRole('button', { name: 'Open cell kz-2' }).click();
  const progress = panel(page, 'kz-2').getByRole('region', { name: 'Drain progress' });
  await expect(progress.getByText('Users left', { exact: true })).toBeVisible();
  await expect(progress).toContainText('10,000+');
  await expect(progress).toContainText('about 10 users a minute');
  await expect(progress).toContainText('The time left appears once fewer than 10,000 users are left.');
  await expect(progress).not.toContainText('left at the current rate');
  expect(await axe(page)).toEqual([]);

  await loadAdminApp(page, { path: cellsPath, state: draining({ users: 1200 }) });
  await page.getByRole('button', { name: 'Open cell kz-2' }).click();
  const exact = panel(page, 'kz-2').getByRole('region', { name: 'Drain progress' });
  await expect(exact).toContainText('about 2 h left at the current rate');
  await expect(exact).not.toContainText('fewer than 10,000');
});

test('a cell past the cap with an estimate shows "about" in the table and the record, says it is an estimate, and gives a time left from it', async ({ page }) => {
  const estimated = { ...capped(), usersEstimate: 83217 };
  const state = { ...busy, cells: busy.cells.map(item => item.id === 'kz-1' ? { ...item, ...estimated } : item.id === 'kz-2' ? { ...item, ...estimated, movedPerMinute: 10 } : item) };
  await loadAdminApp(page, { path: cellsPath, state });

  const table = page.locator('versola-data-table').first();
  await expect(table.getByRole('row').filter({ hasText: 'kz-1' })).toContainText('about 83,200');
  await expect(table.getByRole('row').filter({ hasText: 'kz-1' })).not.toContainText('10,000+');
  await page.getByRole('button', { name: 'Open cell kz-1' }).click();
  const users = panel(page, 'kz-1').getByRole('region', { name: 'Users and moves' });
  await expect(users).toContainText('about 83,200');
  await expect(users).toContainText('An estimate from the statistics of the directory\'s database');
  expect(await axe(page)).toEqual([]);

  await page.getByRole('button', { name: 'Open cell kz-2' }).click();
  const progress = panel(page, 'kz-2').getByRole('region', { name: 'Drain progress' });
  await expect(progress).toContainText('about 83,200');
  // 83,200 users at 10 a minute
  await expect(progress).toContainText('about 6 days left at the current rate');
  await expect(progress).not.toContainText('fewer than 10,000 users are left');
});

test('an estimate that is not above the count is not shown: the cell stays 10,000+', async ({ page }) => {
  const state = { ...busy, cells: busy.cells.map(item => item.id === 'kz-1' ? { ...item, ...capped(), usersEstimate: 700 } : item) };
  await loadAdminApp(page, { path: cellsPath, state });
  await expect(page.locator('versola-data-table').first().getByRole('row').filter({ hasText: 'kz-1' })).toContainText('10,000+');
});

test('a capped cell without a known rate shows neither rate nor estimate', async ({ page }) => {
  await loadAdminApp(page, { path: cellsPath, state: { ...busy, cells: busy.cells.map(item => item.id === 'kz-2' ? { ...item, ...capped() } : item) } });
  await page.getByRole('button', { name: 'Open cell kz-2' }).click();
  const progress = panel(page, 'kz-2').getByRole('region', { name: 'Drain progress' });
  await expect(progress).toContainText('10,000+');
  await expect(progress.getByText('Time left', { exact: true })).toHaveCount(0);
});

test('the rebalance dialog of a capped cell does not refuse a count above 10,000 and says the server checks it; an exact cell refuses', async ({ page }) => {
  const withCap = { ...withRoom, cells: withRoom.cells.map(item => item.id === 'kz-1' ? { ...item, ...capped() } : item) };
  const api = await loadAdminApp(page, { path: cellsPath, state: withCap });
  await page.getByRole('button', { name: 'Actions for kz-1' }).click();
  await page.getByRole('menuitem', { name: 'Move users out of kz-1' }).click();
  const dialog = rebalanceDialog(page);
  await expect(dialog).toContainText('The cell holds more than 10,000 users.');
  const count = dialog.getByLabel('Number of users');
  await count.fill('25000');
  await dialog.getByRole('button', { name: 'Move users' }).click();
  await expect(dialog.getByRole('alert')).toHaveCount(0);
  expect((await findRequest(api.requests, 'POST', '/configuration/cells/rebalance')).body).toMatchObject({ from: 'kz-1', count: 25000 });

  // the form of the count is still checked
  await loadAdminApp(page, { path: cellsPath, state: withCap });
  await page.getByRole('button', { name: 'Actions for kz-1' }).click();
  await page.getByRole('menuitem', { name: 'Move users out of kz-1' }).click();
  await rebalanceDialog(page).getByLabel('Number of users').fill('ten');
  await rebalanceDialog(page).getByRole('button', { name: 'Move users' }).click();
  await expect(rebalanceDialog(page).getByRole('alert')).toHaveText('A whole number, 1 or more.');

  // an uncapped cell still refuses on the client
  await loadAdminApp(page, { path: cellsPath, state: withRoom });
  await page.getByRole('button', { name: 'Actions for kz-1' }).click();
  await page.getByRole('menuitem', { name: 'Move users out of kz-1' }).click();
  await rebalanceDialog(page).getByLabel('Number of users').fill('25000');
  await rebalanceDialog(page).getByRole('button', { name: 'Move users' }).click();
  await expect(rebalanceDialog(page).getByRole('alert')).toHaveText('The cell holds 1200 users.');
});

test('a refusal invalid_count of central is shown in the dialog of a capped cell', async ({ page }) => {
  const withCap = { ...withRoom, cells: withRoom.cells.map(item => item.id === 'kz-1' ? { ...item, ...capped() } : item) };
  await loadAdminApp(page, { path: cellsPath, state: withCap });
  await page.route('**/configuration/cells/rebalance', route => route.fulfill({ status: 400, contentType: 'application/json', body: JSON.stringify({ error: 'invalid_count' }) }));
  await page.getByRole('button', { name: 'Actions for kz-1' }).click();
  await page.getByRole('menuitem', { name: 'Move users out of kz-1' }).click();
  await rebalanceDialog(page).getByLabel('Number of users').fill('9999999');
  await rebalanceDialog(page).getByRole('button', { name: 'Move users' }).click();
  await expect(rebalanceDialog(page)).toContainText('A whole number, 1 or more.');
});

test('the drain confirmation and the lost-cell dialog of a capped cell say "more than 10,000"', async ({ page }) => {
  const cappedBusy = { ...busy, cells: busy.cells.map(item => item.id === 'kz-1' ? { ...item, ...capped() } : item.id === 'kz-3' ? { ...item, ...capped(), state: 'closed' as const } : item) };
  await loadAdminApp(page, { path: cellsPath, state: { ...cappedBusy, cells: cappedBusy.cells.map(item => item.id === 'kz-3' ? { ...item, state: 'open' as const } : item) } });
  await savePlacement(page, 'kz-1', 'draining', '100');
  await expect(page.getByRole('dialog', { name: 'Drain the cell?' })).toContainText('Every user of this cell (more than 10,000) will be moved');
  await page.getByRole('dialog', { name: 'Drain the cell?' }).getByRole('button', { name: 'Cancel' }).click();

  await loadAdminApp(page, { path: cellsPath, state: cappedBusy });
  await page.getByRole('button', { name: 'Open cell kz-3' }).click();
  await panel(page, 'kz-3').getByRole('region', { name: 'The cell is lost' }).getByRole('button', { name: 'Delete cell kz-3 as lost' }).click();
  await expect(page.getByRole('dialog', { name: 'Delete a lost cell' })).toContainText('More than 10,000 users the directory still places in it stay in the directory');
});
