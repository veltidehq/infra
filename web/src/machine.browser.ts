// Browser tests: the page of one Machine, from no report to its facts, its missing parts, and hostile text.
import type { Page } from '@playwright/test';
import {
	type Server,
	administrator,
	answers,
	countLimeButtons,
	expect,
	expectSeen,
	hold,
	test
} from './built-interface';
import { type Assessment, assessment } from './findings';
import { NOW } from './join-proofs';
import { type Machine, type Report, installed, letTimePass, machine, report } from './machines';

const NO_REPORT = /^There is no report yet\./;
const FAILED = 'Infra cannot show this Machine.';
const NOT_FOUND = 'Infra did not find this.';

const list = (page: Page) => page.locator('section#list');
const detail = (page: Page) => page.locator('main');
const rows = (page: Page) => list(page).getByRole('listitem').getByRole('link');
const title = (page: Page, name: string) =>
	detail(page).getByRole('heading', { level: 2, name, exact: true });
const table = (page: Page, name: string) => detail(page).getByRole('table', { name, exact: true });
const tryAgain = (page: Page) => detail(page).getByRole('button', { name: 'Try again' });

/** The value beside a name in the list of facts. */
const fact = (page: Page, name: string) =>
	detail(page)
		.locator('dt')
		.filter({ hasText: new RegExp(`^${name}$`) })
		.locator('xpath=following-sibling::dd[1]');

/** The texts of all rows below the header. */
const cells = (page: Page, name: string) =>
	table(page, name)
		.locator('tbody tr')
		.evaluateAll((all) =>
			all.map((row) => [...row.children].map((cell) => cell.textContent?.trim()))
		);

/** Opens the page of a Machine with this report. */
async function open(page: Page, server: Server, last?: Report): Promise<Machine> {
	const one = machine('web-01');
	server.machines.all = [one, machine('web-02')];
	if (last) server.machines.reports.set(one.id, last);
	await page.goto(`/machines/${one.id}`);
	return one;
}

async function stopClock(page: Page) {
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	await page.clock.pauseAt(start + 1000);
}

test('a row opens the page of its Machine with its facts', async ({ page, server }) => {
	const all = [machine('web-01'), machine('web-02')] as const;
	server.machines.all = [...all];
	server.machines.reports.set(all[1].id, report());
	await page.goto('/machines');
	await expect(rows(page)).toHaveCount(2);
	const [other, one] = all.map(({ name }) => rows(page).filter({ hasText: name }));
	await one!.click();
	await expect(page).toHaveURL(`/machines/${all[1].id}`);
	await expect(page).toHaveTitle('web-02 - Machines - Infra');
	await expectSeen(title(page, 'web-02'));
	await expect(one!).toBeFocused();
	await expect(one!).toHaveAttribute('aria-current', 'true');
	await expect(other!).not.toHaveAttribute('aria-current');

	await expect(fact(page, 'System')).toHaveText('Ubuntu 24.04.3 LTS (x86_64)');
	await expect(fact(page, 'Kernel in use')).toHaveText('6.8.0-88-generic');
	await expect(fact(page, 'Kernel after a reboot')).toHaveText('6.8.0-90-generic');
	await expect(fact(page, 'Last report')).toHaveText('10 March 2026, 09:10');
	const time = fact(page, 'Last report').getByRole('time');
	await expect(time).toHaveAttribute('datetime', '2026-03-10T09:10:00.123Z');
	await expect(fact(page, 'Agent version')).toHaveText('0.1.0');
	await expect(fact(page, 'Virtual machines')).toHaveText('None');
	await expect(fact(page, 'Kubernetes node')).toHaveCount(0);
	expect(await cells(page, 'Services')).toEqual([
		['cron.service', 'active (running)'],
		['backup.service', 'failed (failed)']
	]);
	await expect(detail(page).getByText(/not assessed/)).toHaveCount(0);
	expect(await countLimeButtons(page)).toBe(0);
	expect(new Set(server.machines.inventoriesAsked)).toEqual(new Set([all[1].id]));

	// The next row shows nothing of the one before.
	await other!.click();
	await expectSeen(title(page, 'web-01'));
	await expectSeen(detail(page).getByText(NO_REPORT));
	await expect(detail(page).locator('dl, table')).toHaveCount(0);
});

test('the facts take the place of "no report yet" without a reload', async ({ page, server }) => {
	await stopClock(page);
	const one = await open(page, server);
	await expectSeen(detail(page).getByText(NO_REPORT));
	await page.evaluate(() => Object.assign(window, { isSameDocument: true }));
	server.machines.reports.set(one.id, report());
	await letTimePass(page);
	await expect(fact(page, 'Kernel in use')).toHaveText('6.8.0-88-generic');
	await expect(detail(page).getByText(NO_REPORT)).toHaveCount(0);

	// A report comes one time in each hour, so the page asks less often now.
	const asked = server.machines.inventoriesAsked.length;
	await letTimePass(page, 30_000);
	expect(server.machines.inventoriesAsked.length).toBe(asked);
	server.machines.reports.set(one.id, report({ running_kernel: '6.8.0-90-generic' }));
	await letTimePass(page, 36_000);
	await expect(fact(page, 'Kernel in use')).toHaveText('6.8.0-90-generic');
	expect(server.machines.inventoriesAsked.length).toBe(asked + 1);
	expect(await page.evaluate(() => 'isSameDocument' in window)).toBe(true);

	// Without Infra, the facts stay with their time.
	server.machines.inventoryAnswer = answers.databaseDown;
	await letTimePass(page, 66_000);
	expect(server.machines.inventoriesAsked.length).toBe(asked + 2);
	await expect(fact(page, 'Last report')).toHaveText('10 March 2026, 09:10');
	await expect(detail(page).getByRole('alert')).toHaveCount(0);
});

test('a Machine that runs virtual machines, or a managed node, says so', async ({
	page,
	server
}) => {
	for (const [managed_node, words] of [
		['eks', 'Managed by Amazon EKS'],
		['aks', 'Managed by Azure AKS'],
		['gke', 'Managed by Google GKE'],
		['other', 'Managed by a cloud that this version of Infra does not know']
	] as const) {
		await open(page, server, report({ managed_node, virtual_machines: 3 }));
		await expect(fact(page, 'Kubernetes node')).toHaveText(words);
		await expect(fact(page, 'Virtual machines')).toHaveText('3 running on this Machine');
	}
});

test('each package has its facts, and why it is not assessed', async ({ page, server }) => {
	const packages = [
		installed('bash', { offered_version: '1.0-2', is_held: true }),
		installed('docker-ce', { origins: ['Docker', ''], not_assessed: 'other_source' }),
		installed('local', { origins: [], not_assessed: 'unknown_source', is_held: true })
	];
	const snaps = [
		{ name: 'core22', version: '20250730' },
		{ name: 'lxd', version: '5.21' }
	];
	const not_assessed: Report['not_assessed'] = [
		{ reason: 'snap', count: 2 },
		{ reason: 'other_source', count: 1 },
		{ reason: 'unknown_source', count: 1 }
	];
	await open(page, server, report({ packages, snaps, not_assessed }));
	await expectSeen(
		detail(page).getByText(
			'4 packages are not assessed: 2 snaps, 1 from another repository, 1 from an unknown repository.',
			{ exact: true }
		)
	);
	const other = 'Not assessed: from another repository';
	const unknown = 'Held. Not assessed: from an unknown repository';
	expect(await cells(page, 'Packages')).toEqual([
		['bash', '1.0-1', '1.0-2', 'amd64', 'bash', 'Ubuntu', 'Held'],
		['docker-ce', '1.0-1', '', 'amd64', 'docker-ce', 'Docker, A repository without a name', other],
		['local', '1.0-1', '', 'amd64', 'local', 'None', unknown],
		['core22', '20250730', '', '', '', 'Snap', 'Not assessed: a snap'],
		['lxd', '5.21', '', '', '', 'Snap', 'Not assessed: a snap']
	]);
	await expect(table(page, 'Packages').getByRole('columnheader')).toHaveCount(7);
	await expect(table(page, 'Packages').getByRole('rowheader')).toHaveCount(5);
});

test('one package and another system have their own words', async ({ page, server }) => {
	const packages = [installed('bash', { not_assessed: 'unsupported_system' })];
	const not_assessed: Report['not_assessed'] = [{ reason: 'unsupported_system', count: 1 }];
	await open(page, server, report({ packages, not_assessed }));
	const sentence = '1 package is not assessed: 1 on a system that Infra does not support.';
	await expectSeen(detail(page).getByText(sentence, { exact: true }));
});

test('the packages without an answer count with the others, and an ended release says so', async ({
	page,
	server
}) => {
	const one = await open(
		page,
		server,
		report({ not_assessed: [{ reason: 'other_source', count: 1200 }] })
	);
	const not_assessed: Assessment['not_assessed'] = [
		{ reason: 'no_data', count: 2 },
		{ reason: 'match_failed', count: 1 }
	];
	const ended = 'This release gets no more security updates.';
	await expect(detail(page).getByText(ended)).toHaveCount(0);
	server.machines.assessments.set(one.id, assessment({ not_assessed, is_release_ended: true }));
	await page.reload();
	const sentence =
		'1,203 packages are not assessed: 1,200 from another repository, 2 without vulnerability data, 1 that Infra could not match.';
	await expectSeen(detail(page).getByText(sentence, { exact: true }));
	await expectSeen(detail(page).getByText(ended, { exact: true }));
});

test('a missing part has its reason in its place, and never an empty table', async ({
	page,
	server
}) => {
	const missing = { next_kernel: null, services: null, packages: null, snaps: null };
	const gaps: Report['gaps'] = [
		{ part: 'next_kernel', reason: 'own_choice' },
		{ part: 'services', reason: 'no_systemd' },
		{ part: 'packages', reason: 'unsupported_system' },
		{ part: 'updates', reason: 'unsupported_system' },
		{ part: 'snaps', reason: 'failed' }
	];
	await open(page, server, report({ ...missing, gaps }));
	await expect(fact(page, 'Kernel after a reboot')).toHaveText(
		'Unknown: somebody chose another entry of the boot menu.'
	);
	for (const sentence of [
		'Infra does not know the services: this Machine runs without systemd.',
		'Infra does not know the packages: the Agent cannot read them on this system.',
		'Infra does not know the snaps: a program on this Machine failed.'
	]) {
		await expectSeen(detail(page).getByText(sentence, { exact: true }));
	}
	await expect(detail(page).getByRole('table')).toHaveCount(0);
	await expect(detail(page).getByText(/has no (services|packages)/)).toHaveCount(0);

	// Snaps can be known, here that there is none, when the packages are not.
	const other: Report['gaps'] = [{ part: 'packages', reason: 'unsupported_system' }];
	await open(page, server, report({ packages: null, snaps: [], gaps: other }));
	const noPackages = detail(page).getByText(/^Infra does not know the packages: /);
	// The tables before it can fill the window.
	await noPackages.evaluate((one) => one.scrollIntoView({ block: 'center' }));
	await expectSeen(noPackages);
	await expect(detail(page).getByText('This Machine has no packages.')).toHaveCount(0);

	// Without package lists, the packages are there, and no empty cell looks like "no update".
	const updates: Report['gaps'] = [{ part: 'updates', reason: 'no_package_lists' }];
	const packages = [installed('bash', { origins: [], not_assessed: 'unknown_source' })];
	await open(page, server, report({ gaps: updates, services: [], packages }));
	await expectSeen(
		detail(page).getByText(
			'Infra does not know the offered versions and the repositories: this Machine does not have all package lists, so run apt-get update or dnf makecache on it.'
		)
	);
	await expect(table(page, 'Packages')).toHaveCount(1);
	await expectSeen(detail(page).getByText('This Machine has no services.', { exact: true }));
});

test('hostile text is only text', async ({ page, server }) => {
	const hostile = '<img src=x onerror="document.title=1"><script>document.title=1</script>';
	const packages = [installed(hostile, { version: hostile, origins: [hostile], source: hostile })];
	const system = {
		id: hostile,
		version: hostile,
		name: hostile,
		architecture: hostile,
		is_image_based: false
	};
	await open(
		page,
		server,
		report({
			system,
			running_kernel: hostile,
			next_kernel: hostile,
			agent_version: hostile,
			// A report can also repeat a name.
			packages: [...packages, ...packages],
			services: [1, 2].map(() => ({ name: hostile, state: hostile, sub_state: hostile })),
			snaps: [{ name: hostile, version: hostile }]
		})
	);
	await expect(fact(page, 'Kernel in use')).toHaveText(hostile);
	await expect(fact(page, 'System')).toHaveText(`${hostile} (${hostile})`);
	expect((await cells(page, 'Services')).map(([name]) => name)).toEqual([hostile, hostile]);
	const names = (await cells(page, 'Packages')).map(([name]) => name);
	expect(names).toEqual([hostile, hostile, hostile]);
	await expect(page.locator('main img, main script')).toHaveCount(0);
	await expect(page).toHaveTitle('web-01 - Machines - Infra');
});

test('an unknown Machine has the page "not found"', async ({ page, server }) => {
	await open(page, server);
	for (const id of [crypto.randomUUID(), 'no-id']) {
		await page.goto(`/machines/${id}`);
		await expectSeen(page.getByRole('heading', { level: 1, name: NOT_FOUND }));
		await expect(page).toHaveTitle('Machine not found - Infra');
		await expect(list(page)).toHaveCount(0);
	}
	// The way back still works.
	await page
		.getByRole('navigation', { name: 'Main' })
		.getByRole('link', { name: 'Machines' })
		.click();
	await expect(rows(page)).toHaveCount(2);
});

test('a first answer that fails gives an alert, and only Try again asks', async ({
	page,
	server
}) => {
	await stopClock(page);
	const held = hold(answers.proxyPage);
	server.machines.inventoryAnswer = held.answer;
	await open(page, server, report());
	await expect(detail(page).locator('[aria-busy=true]')).toHaveCount(1);
	held.release();
	await expect(detail(page).getByRole('alert')).toHaveText(FAILED);
	const asked = server.machines.inventoriesAsked.length;
	await letTimePass(page);
	expect(server.machines.inventoriesAsked.length).toBe(asked);
	server.machines.inventoryAnswer = undefined;
	await tryAgain(page).click();
	await expect(fact(page, 'Agent version')).toHaveText('0.1.0');
	await expect(detail(page).getByRole('alert')).toHaveCount(0);
	// The button with the focus went away.
	await expect(title(page, 'web-01')).toBeFocused();
});

test('a session that ended leads to the sign-in page', async ({ page, server }) => {
	await stopClock(page);
	await open(page, server);
	await expectSeen(detail(page).getByText(NO_REPORT));
	server.session = undefined;
	await letTimePass(page);
	await expectSeen(page.getByText('Your session ended.', { exact: true }));
	server.session = { ...administrator };
});

test('Add a Machine closes the open Machine, and a row closes the steps', async ({
	page,
	server
}) => {
	const one = await open(page, server, report());
	await expectSeen(title(page, 'web-01'));
	await page.getByRole('button', { name: 'Add a Machine' }).click();
	await expect(page).toHaveURL('/machines');
	await expect(title(page, 'Add a Machine')).toBeFocused();
	await expect(detail(page).locator('dl')).toHaveCount(0);
	await rows(page).first().click();
	await expect(page).toHaveURL(`/machines/${one.id}`);
	await expect(fact(page, 'Agent version')).toHaveText('0.1.0');
	await page.goBack();
	await expectSeen(title(page, 'What this page shows'));
});

for (const size of [
	{ width: 1023, height: 900 },
	{ width: 320, height: 640 }
]) {
	test(`a window of ${size.width}px shows the list or the Machine`, async ({ page, server }) => {
		await page.setViewportSize(size);
		const longest = 'a'.repeat(256);
		const one = machine('web-01');
		server.machines.all = [one];
		const system = {
			id: 'ubuntu',
			version: '24.04',
			name: longest,
			architecture: 'x86_64',
			is_image_based: false
		};
		server.machines.reports.set(one.id, report({ system, packages: [installed(longest)] }));
		await page.goto('/machines');
		await expectSeen(rows(page).first());
		await expect(detail(page)).toBeHidden();
		await rows(page).first().click();
		await expect(title(page, 'web-01')).toBeFocused();
		await expect(list(page)).toBeHidden();
		// Only the box of the table scrolls, and not the page.
		const box = detail(page).getByRole('region', { name: 'Packages' });
		await box.focus();
		expect(await box.evaluate((one) => one.scrollWidth > one.clientWidth)).toBe(true);
		await page.keyboard.press('ArrowRight');
		await expect.poll(() => box.evaluate((one) => one.scrollLeft)).toBeGreaterThan(0);
		const width = await page.evaluate(() => document.documentElement.scrollWidth);
		expect(width).toBe(size.width);
		await detail(page).getByRole('link', { name: 'Back to Machines' }).click();
		await expect(page).toHaveURL('/machines');
		await expectSeen(rows(page).first());
	});
}
