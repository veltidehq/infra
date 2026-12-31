// Browser tests: the five groups of the page Machines, what each row says, the states of the filter, and the search for a system.
import type { Page } from '@playwright/test';
import { type Server, expect, expectSeen, test } from './built-interface';
import { type Assessment, assessment, oldKernel, restartOf } from './findings';
import { NOW } from './join-proofs';
import { letTimePass, machine, reportedAgo } from './machines';

const list = (page: Page) => page.locator('section#list');
const rows = (page: Page) => list(page).getByRole('listitem');
const groups = (page: Page) => list(page).getByRole('heading', { level: 2 });
const row = (page: Page, name: string) => rows(page).filter({ hasText: name });
const REBOOT = 'Reboot: the old kernel still runs';

const MACHINES: [name: string, hours: number, known: Partial<Assessment>][] = [
	['no-updates', 1, { update_count: null }],
	['not-matched', 1, { state: 'waiting', finding_count: null, update_count: null }],
	['no-data', 1, { state: 'no_data', finding_count: null }],
	['no-packages', 1, { state: 'no_packages', finding_count: null, update_count: null }],
	['good', 1, { system: 'rocky', release: '9' }],
	['updates', 1, { update_count: 3 }],
	['library', 1, { restart: restartOf({ services: ['nginx', 'php-fpm'] }) }],
	['kernel', 1, { restart: oldKernel, update_count: 2, system: 'debian', release: '13' }],
	['old-release', 1, { restart: oldKernel, is_release_ended: true }],
	['silent', 5, { restart: oldKernel, update_count: 1 }]
];

function plant(server: Server) {
	server.machines.all = MACHINES.map(([name, hours]) => reportedAgo(machine(name), hours));
	for (const [place, [, , known]] of MACHINES.entries())
		server.machines.assessments.set(server.machines.all[place]!.id, assessment(known));
}

test('each Machine is in the first group that fits, and its row says why', async ({
	page,
	server
}) => {
	plant(server);
	server.machines.all.push(machine('new'));
	await page.goto('/machines');
	await expect(groups(page)).toHaveText([
		'To check 1',
		'Restart needed 3',
		'Updates available 1',
		'Up to date 1',
		'Not assessed 5'
	]);
	const last = 'Last report 1 h ago';
	const said = [
		['silent', 'Not reporting. Last report 5 h ago'],
		['library', 'Restart nginx and php-fpm'],
		['kernel', REBOOT],
		['old-release', `Release ended. ${REBOOT}`],
		['updates', last],
		['good', last],
		['no-updates', `Updates unknown. ${last}`],
		['not-matched', `Not matched yet. ${last}`],
		['no-data', `No vulnerability data. ${last}`],
		['no-packages', `Packages unknown. ${last}`],
		['new', 'Joined on 9 March 2026, 14:30']
	] as const;
	await expect(rows(page)).toHaveCount(said.length);
	for (const [place, [name, words]] of said.entries())
		await expect(rows(page).nth(place)).toHaveText(new RegExp(`^\\s*${name}\\s*${words}\\s*$`));
});

test('a state also finds a Machine that is in an earlier group', async ({ page, server }) => {
	plant(server);
	await page.goto('/machines');
	const state = list(page).getByLabel('State', { exact: true });
	for (const [name, address, found] of [
		['Restart needed', 'restart-needed', ['silent', 'library', 'kernel', 'old-release']],
		['Updates available', 'updates-available', ['silent', 'kernel', 'updates']],
		['Up to date', 'up-to-date', ['library', 'old-release', 'good']],
		['Not assessed', 'not-assessed', ['no-updates', 'not-matched', 'no-data', 'no-packages']],
		['End of life', 'end-of-life', ['old-release']]
	] as const) {
		await state.selectOption(name);
		await expect(page).toHaveURL(`/machines?state=${address}`);
		await expect(rows(page)).toContainText([...found]);
		await expect(rows(page)).toHaveCount(found.length);
	}
	await page.reload();
	await expect(state).toHaveValue('end-of-life');
	await expect(row(page, 'old-release')).toBeVisible();
});

test('the search finds a system', async ({ page, server }) => {
	plant(server);
	await page.goto('/machines');
	const search = list(page).getByLabel('Find a name or system', { exact: true });
	await search.fill('rocky linux');
	await expect(rows(page)).toHaveCount(1);
	await expect(rows(page)).toContainText('good');
	await search.fill('debian 13');
	await expect(rows(page)).toHaveCount(1);
	await expect(rows(page)).toContainText('kernel');
});

test('long words stay on one line in a narrow window', async ({ page, server }) => {
	await page.setViewportSize({ width: 320, height: 900 });
	const names = Array.from({ length: 3 }, (_, place) => `a-long-service-${place}`);
	const one = reportedAgo(machine('web-01'), 1);
	server.machines.all = [one, reportedAgo(machine('web-02'), 1)];
	const restart = restartOf({ needs: 'no_safe_restart', services: names, others: names });
	server.machines.assessments.set(one.id, assessment({ restart }));
	await page.goto('/machines');
	await expect(row(page, 'web-01')).toContainText('Restart a-long-service-0');
	const height = async (name: string) => (await row(page, name).boundingBox())?.height;
	expect(await height('web-01')).toBe(await height('web-02'));
	expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
});

test('a new kernel changes the words of the row, and its group after an update of the list', async ({
	page,
	server
}) => {
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	await page.clock.pauseAt(start + 1000);
	const one = reportedAgo(machine('web-01'), 1);
	server.machines.all = [one];
	await page.goto('/machines');
	await expect(groups(page)).toHaveText(['Up to date 1']);
	server.machines.assessments.set(one.id, assessment({ restart: oldKernel }));
	await letTimePass(page);
	await expect(rows(page)).toContainText(REBOOT);
	await expect(groups(page)).toHaveText(['Up to date 1']);
	await expectSeen(list(page).getByText('1 Machine changed'));
	await list(page).getByRole('button', { name: 'Update the list' }).click();
	await expect(groups(page)).toHaveText(['Restart needed 1']);
});
