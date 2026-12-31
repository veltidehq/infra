// Browser tests: the table of the Machines of one CVE: its cells, its order, and an open table that never moves by itself.
import type { Page } from '@playwright/test';
import { assessed, known } from './all-findings';
import { type Server, answers, expect, expectSeen, test } from './built-interface';
import { NOW } from './join-proofs';
import { letTimePass } from './machines';

const detail = (page: Page) => page.locator('main');
const table = (page: Page) =>
	detail(page).getByRole('table', { name: 'Machines that have or had CVE-1', exact: true });
const names = (page: Page) => table(page).getByRole('rowheader').getByRole('link');
const row = (page: Page, name: string) =>
	table(page)
		.getByRole('row')
		.filter({ has: page.getByRole('link', { name, exact: true }) });
const header = (page: Page, name: string) =>
	table(page).getByRole('columnheader', { name, exact: true });
const title = (page: Page) => detail(page).getByRole('heading', { level: 2, name: 'CVE-1' });
const PATH = '/findings/CVE-1/machines';
const MINUTE = 60_000;
const KERNEL = { source: 'linux', packages: ['linux-image-6.8.0-31-generic'] };

function plant(server: Server) {
	server.allFindings.machines = [
		assessed('web-10'),
		assessed('web-9', 'rocky', '9'),
		assessed('db-01', 'debian', '13')
	];
	server.allFindings.findings = [
		known('CVE-1', { ...KERNEL, on: ['web-10'], version: '6.8.0-31.31' }),
		known('CVE-1', {
			on: ['web-10'],
			source: 'linux-aws',
			packages: ['linux-image-aws'],
			version: '6.9',
			fix: 'not_released',
			since: '2026-12-02T08:14:00.000000Z'
		}),
		known('CVE-1', { on: ['web-9'], packages: ['openssl', 'libssl3t64'], fix: 'not_released' }),
		known('CVE-1', { on: ['db-01'], version: '3.5.0-1', offered: null })
	];
}

async function openWithClock(page: Page) {
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	await page.clock.pauseAt(start + 1000);
	await page.goto(PATH);
}

test('each Machine is one row with its state, its versions and its fix', async ({
	page,
	server
}) => {
	plant(server);
	await page.goto(PATH);
	await expect(table(page).getByRole('columnheader')).toHaveText([
		'Machine',
		'State',
		'Installed version',
		'New version',
		'Fix'
	]);
	const cells = (name: string) => row(page, name).getByRole('cell');
	await expect(row(page, 'web-9').getByRole('rowheader')).toHaveText(/^web-9\s+Rocky Linux 9$/);
	// Two packages with one version, and no update with the fix.
	await expect(cells('web-9')).toHaveText([
		'Open since 23 Dec',
		'3.0.13-0ubuntu3',
		'None with the fix',
		'Not released yet'
	]);
	// Two source packages: both versions with their packages, the worst word and the earliest date.
	await expect(cells('web-10')).toHaveText([
		'Open since 2 Dec',
		/^\s*6\.8\.0-31\.31\s+linux-image-6\.8\.0-31-generic\s*6\.9\s+linux-image-aws\s*$/,
		'3.0.13-0ubuntu3.7',
		'Not released yet'
	]);
	await expect(cells('db-01').nth(2)).toHaveText('Not known');
	const id = server.allFindings.machines[1]!.id;
	await expect(names(page).filter({ hasText: 'web-9' })).toHaveAttribute(
		'href',
		`/machines/${id}/findings`
	);
});

test('a header sorts, again the other way, and a row without a value is last', async ({
	page,
	server
}) => {
	plant(server);
	await page.goto(PATH);
	await expect(names(page)).toHaveText(['db-01', 'web-9', 'web-10']);
	// The first order has the open ones first, and no header has it.
	await expect(table(page).locator('[aria-sort]')).toHaveCount(0);
	const button = (name: string) => header(page, name).getByRole('button');
	await button('Machine').click();
	await expect(header(page, 'Machine')).toHaveAttribute('aria-sort', 'ascending');
	await expect(names(page)).toHaveText(['db-01', 'web-9', 'web-10']);
	await button('Machine').click();
	await expect(names(page)).toHaveText(['web-10', 'web-9', 'db-01']);
	await expect(header(page, 'Machine')).toHaveAttribute('aria-sort', 'descending');
	await button('State').focus();
	await page.keyboard.press('Enter');
	await expect(names(page)).toHaveText(['web-10', 'db-01', 'web-9']);
	await expect(header(page, 'State')).toHaveAttribute('aria-sort', 'ascending');
	await expect(header(page, 'Machine')).not.toHaveAttribute('aria-sort');
	await expect(button('State')).toBeFocused();
	for (const sort of ['ascending', 'descending']) {
		await button('New version').click();
		await expect(header(page, 'New version')).toHaveAttribute('aria-sort', sort);
		await expect(names(page)).toHaveText(['web-10', 'db-01', 'web-9']);
	}
});

test('new values come in place, and another set of Machines waits for a person', async ({
	page,
	server
}) => {
	plant(server);
	await openWithClock(page);
	await header(page, 'Fix').getByRole('button').click();
	await expect(names(page)).toHaveText(['db-01', 'web-9', 'web-10']);
	const { findings, machines } = server.allFindings;
	findings[3] = { ...findings[3]!, fix: 'refused' };
	await letTimePass(page, MINUTE);
	await expect(row(page, 'db-01')).toContainText('The vendor will not fix this');
	await expect(names(page)).toHaveText(['db-01', 'web-9', 'web-10']);
	const changed = detail(page).getByText('The Machines changed.', { exact: true });
	await expect(changed).toHaveCount(0);

	findings[2] = { ...findings[2]!, fix: 'held' };
	await letTimePass(page, MINUTE);
	await expect(row(page, 'web-9')).toContainText('Blocked by a hold on the Machine');
	const box = await table(page).boundingBox();
	machines.push(assessed('app-01'));
	findings.splice(2, 1, known('CVE-1', { on: ['app-01'] }));
	await letTimePass(page, MINUTE);
	await expectSeen(changed);
	await expect(names(page)).toHaveText(['db-01', 'web-9', 'web-10']);
	// It left, and its last values stay.
	await expect(row(page, 'web-9')).toContainText('Blocked by a hold on the Machine');
	expect(await table(page).boundingBox()).toEqual(box);
	await detail(page).getByRole('button', { name: 'Update the table' }).click();
	await expect(names(page)).toHaveText(['app-01', 'web-10', 'db-01']);
	await expect(changed).toHaveCount(0);
	await expect(title(page)).toBeFocused();

	// Infra is away, and the table stays.
	server.allFindings.affectedAnswer = answers.databaseDown;
	await letTimePass(page, MINUTE);
	await expect(names(page)).toHaveCount(3);
});

test('a first answer that fails has "Try again"', async ({ page, server }) => {
	plant(server);
	server.allFindings.affectedAnswer = answers.proxyPage;
	await page.goto(PATH);
	await expect(detail(page).getByRole('alert')).toHaveText('Infra cannot show the Machines.');
	server.allFindings.affectedAnswer = undefined;
	await detail(page).getByRole('button', { name: 'Try again' }).click();
	await expect(names(page)).toHaveCount(3);
	await expect(title(page)).toBeFocused();
});

test('long names and versions wrap, and only the box of the table scrolls', async ({
	page,
	server
}) => {
	const name = 'a'.repeat(64);
	const version = `1:${'9.'.repeat(60)}1`;
	server.allFindings.machines = [assessed(name)];
	server.allFindings.findings = [known('CVE-1', { on: [name], version, offered: [version] })];
	for (const width of [1440, 320]) {
		await page.setViewportSize({ width, height: 900 });
		await page.goto(PATH);
		await expect(names(page)).toHaveText(name);
		const cut = await table(page).evaluate((element) => {
			const cells = [...element.querySelectorAll('th, td, a, span')];
			return cells.filter((one) => {
				const { overflowX, textOverflow } = getComputedStyle(one);
				const isWider = one.clientWidth > 0 && one.scrollWidth > one.clientWidth;
				return isWider || overflowX === 'hidden' || textOverflow === 'ellipsis';
			}).length;
		});
		expect(cut, `${width}`).toBe(0);
		expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(width);
	}
	const box = detail(page).getByRole('region', { name: 'Machines that have or had CVE-1' });
	expect(await box.evaluate((one) => one.scrollWidth > one.clientWidth)).toBe(true);
});
