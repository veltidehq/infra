// Browser tests: the ended Findings: the lists for Fixed, Confirmed and Closed, one CVE with Machines in each state, and the tab of a Machine.
import type { Page } from '@playwright/test';
import { type Known, assessed, change, known } from './all-findings';
import { type Server, expect, expectSeen, test } from './built-interface';
import { assessment, confirmed, finding, findings, fixed } from './findings';
import { machine, report } from './machines';

const list = (page: Page) => page.locator('section#list');
const rows = (page: Page) => list(page).getByRole('listitem');
const detail = (page: Page) => page.locator('main');
const row = (page: Page, name: string) =>
	detail(page).getByRole('row', { name: new RegExp(`^${name}`) });
const ended = (state: NonNullable<Known['state']>, on: string[], more: Partial<Known> = {}) =>
	known('CVE-1', { state, fix: 'installed', on, since: '2026-12-24T08:14:00.000000Z', ...more });

/** `CVE-1` is Open on 1 Machine, and it ended on 7 others in each way. */
function plant(server: Server) {
	const names = ['web-01', 'web-02', 'web-03', 'web-04', 'web-05', 'web-06', 'web-07', 'a-old'];
	server.allFindings.machines = names.map((name) => assessed(name));
	server.allFindings.machines.at(-1)!.is_removed = true;
	server.allFindings.findings = [
		known('CVE-1', { on: ['web-07'], severity: 'critical' }),
		ended('fixed', ['web-01']),
		ended('fixed', ['web-02'], { stopped_by: 'not_reporting' }),
		ended('fixed', ['web-03'], { stopped_by: 'agent_revoked' }),
		ended('fixed', ['web-04'], { stopped_by: 'identity_conflict' }),
		ended('fixed', ['web-05'], { waits_since: '2026-12-26T08:14:00.000000Z' }),
		ended('confirmed', ['web-06'], { since: '2026-12-25T08:14:00.000000Z' }),
		ended('closed', ['a-old']),
		// The same CVE in another package of a Machine that still has it.
		ended('fixed', ['web-07'], { source: 'linux' })
	];
}

test('each state has a list, and an ended Finding never needs attention', async ({
	page,
	server
}) => {
	plant(server);
	await page.goto('/findings');
	await expect(rows(page)).toHaveText([/CVE-1\s+Update available 1 Machine$/]);
	const summary = list(page).locator('header').getByRole('paragraph');
	await expect(summary).toHaveText('1 vulnerability on 1 Machine. 1 needs attention.');
	const state = list(page).getByLabel('State', { exact: true });
	for (const [name, machines] of [
		['Fixed', '6 Machines'],
		['Confirmed', '1 Machine'],
		['Closed', '1 Machine']
	] as const) {
		await state.selectOption(name);
		await expect(page).toHaveURL(`/findings?state=${name.toLowerCase()}`);
		await expect(rows(page)).toHaveText([new RegExp(`CVE-1\\s+${name} ${machines}$`)]);
		await expect(summary).toHaveText(`1 vulnerability on ${machines}.`);
	}
	// The badge counts only what the Machines have now.
	await expect(page.getByRole('link', { name: 'Findings, 1 needs attention' })).toBeVisible();

	// A removed Machine has no page, and each other row opens the same state.
	await list(page).getByRole('button', { name: 'By Machine', exact: true }).click();
	await expect(rows(page)).toHaveText([/^a-old\s+removed\s+Ubuntu 24\.04 1 Finding$/]);
	await expect(rows(page).getByRole('link')).toHaveCount(0);
	await state.selectOption('Confirmed');
	const id = server.allFindings.machines[5]!.id;
	await expect(rows(page).getByRole('link')).toHaveAttribute(
		'href',
		`/machines/${id}/findings?findings=confirmed`
	);
});

test('the Overview says in words that the Machines differ, and the open one is first', async ({
	page,
	server
}) => {
	plant(server);
	await page.goto('/findings/CVE-1');
	const facts = detail(page).locator('dl');
	await expect(facts).toContainText(/State\s*Open on 1, Fixed on 5, Confirmed on 1, Closed on 1/);
	await expect(facts).toContainText('1 Machine, first on 23 Dec');
	await expect(facts).toContainText('Update available');
	const machines = detail(page).getByRole('list', { name: 'Machines' }).getByRole('listitem');
	await expect(machines).toHaveText([
		/^web-07\s+Ubuntu 24\.04 · Update available$/,
		/^web-01\s+Ubuntu 24\.04 · Fixed on 24 Dec$/,
		/^web-02/,
		/^web-03/,
		/^web-04/
	]);
	await expectSeen(detail(page).getByText('1 Machine has it. An update is available.'));

	// Without an open one, the CVE is still there, and nobody has to do anything.
	server.allFindings.findings.shift();
	await page.reload();
	await expect(facts).toContainText(/State\s*Fixed on 6, Confirmed on 1, Closed on 1/);
	await expect(facts).toContainText('No Machine now');
	await expect(facts).not.toContainText('The fix');
	await expectSeen(detail(page).getByText('No Machine has this vulnerability now.'));
	await expect(machines).toHaveCount(5);
});

test('the table says what each fixed Machine waits for', async ({ page, server }) => {
	plant(server);
	await page.goto('/findings/CVE-1/machines');
	const names = detail(page).getByRole('rowheader');
	await expect(names).toHaveText(
		[/web-07/, ...[1, 2, 3, 4, 5, 6].map((n) => `web-0${n}`), /a-old/].map((one) => new RegExp(one))
	);
	for (const [name, chip, note] of [
		['web-01', 'Fixed on 24 Dec', 'Confirmed after 24 hours if it stays so'],
		['web-02', 'Fixed on 24 Dec', 'Not confirmed: web-02 stopped reporting'],
		['web-03', 'Fixed on 24 Dec', 'Not confirmed: its Agent was revoked'],
		['web-04', 'Fixed on 24 Dec', 'Not confirmed: two Agents use its identity'],
		['web-05', 'Fixed on 24 Dec', 'The 24 hours began again on 26 Dec'],
		['web-06', 'Confirmed on 25 Dec', ''],
		['a-old', 'Closed: Machine removed', '']
	] as const) {
		const cells = row(page, name).getByRole('cell');
		await expect(cells.first()).toHaveText(new RegExp(`^\\s*${chip}\\s*${note}\\s*$`));
		await expect(cells.nth(1)).toHaveText(/^\s*Before:\s+3\.0\.13-0ubuntu3\s*$/);
		await expect(cells.nth(2)).toHaveText('Not needed');
		await expect(cells.nth(3)).toHaveText('Not needed');
	}
	await expect(row(page, 'a-old').getByRole('link')).toHaveCount(0);
	// The number of the tab is the one of the rows, and a link opens the list that has the Finding.
	await expect(detail(page).getByRole('link', { name: 'Machines, 8', exact: true })).toBeVisible();
	for (const [name, query] of [
		['web-07', ''],
		['web-01', '?findings=fixed'],
		['web-06', '?findings=confirmed']
	] as const) {
		const { id } = server.allFindings.machines.find((one) => one.name === name)!;
		const link = row(page, name).getByRole('link');
		await expect(link).toHaveAttribute('href', `/machines/${id}/findings${query}`);
	}
	await expect(row(page, 'a-old').getByRole('rowheader')).toContainText('removed');
	// No state has a colour of its own.
	const chips = ['web-07', 'web-01', 'web-06', 'a-old'].map((name) =>
		row(page, name)
			.getByRole('cell')
			.first()
			.locator('span')
			.first()
			.evaluate((chip) => [getComputedStyle(chip).color, getComputedStyle(chip).backgroundColor])
	);
	expect(new Set((await Promise.all(chips)).map(String)).size).toBe(1);
});

test('a vulnerability that came back says so with its day, and keeps its changes', async ({
	page,
	server
}) => {
	const back = { came_back: true, since: '2026-12-28T08:14:00.000000Z' };
	server.allFindings.machines = ['web-01', 'web-02'].map((name) => assessed(name));
	server.allFindings.findings = [
		known('CVE-1', { ...back, on: ['web-01'] }),
		known('CVE-1', { ...back, on: ['web-02'], fix: 'installed' })
	];
	server.allFindings.changes = [
		change('a-old', '2026-12-29T08:14:00.000000Z', {
			old_state: 'fixed',
			new_state: 'closed',
			cause: 'machine_removed',
			is_machine_removed: true
		}),
		change('web-01', '2026-12-28T08:14:00.000000Z', { old_state: 'confirmed' }),
		change('web-01', '2026-12-25T08:14:00.000000Z', {
			old_state: 'fixed',
			new_state: 'confirmed'
		}),
		change('web-01', '2026-12-24T08:14:00.000000Z', { old_state: 'open', new_state: 'fixed' })
	];
	await page.goto('/findings/CVE-1/machines');
	await expect(row(page, 'web-01')).toContainText('It came back on 28 Dec');
	await expect(row(page, 'web-02')).toContainText(/Restart needed.*It came back on 28 Dec/);
	await page.goto('/findings/CVE-1/history');
	await expect(detail(page).getByRole('listitem')).toHaveText([
		/^a-old removed\s+08:14\s+Closed\s+openssl\s+Machine removed$/,
		/^web-01\s+08:14\s+Open It came back\s+openssl\s+Outside Infra$/,
		/^web-01\s+08:14\s+Confirmed\s+openssl\s+Outside Infra$/,
		/^web-01\s+08:14\s+Fixed\s+openssl\s+Outside Infra$/
	]);
	await expectSeen(
		detail(page).getByText(/“Fixed” means that a report showed no vulnerable version/)
	);
});

test('the tab of a Machine shows the ended Findings when a person asks for them', async ({
	page,
	server
}) => {
	const one = machine('web-02');
	server.machines.all = [one];
	server.machines.reports.set(one.id, report());
	server.machines.assessments.set(one.id, assessment({ finding_count: 1 }));
	const stopped = {
		waits_since: '2025-12-24T08:14:00.123456Z',
		stopped_by: 'not_reporting'
	} as const;
	const many = findings(11, { ...confirmed('CVE-9'), id: undefined });
	const manyFixed = findings(11, { ...fixed('CVE-9', { confirmation: stopped }), id: undefined });
	server.machines.known.findings.set(one.id, {
		high: {
			openssl: [finding('CVE-1'), fixed('CVE-2', { confirmation: stopped })],
			linux: many.map((one, place) => ({ ...one, id: `CVE-2024-${place}` })),
			nginx: manyFixed.map((one, place) => ({ ...one, id: `CVE-2025-${place}` }))
		}
	});
	await page.goto(`/machines/${one.id}/findings`);
	const button = (name: string) => detail(page).getByRole('button', { name, exact: true });
	const items = detail(page).getByRole('list', { name: /^High/ }).getByRole('listitem');
	await expect(items).toHaveText([/CVE-1.*Open since 23 Dec/]);
	await expect(button('Now')).toHaveAttribute('aria-pressed', 'true');
	await button('Fixed 12').click();
	await expect(button('Fixed 12')).toBeFocused();
	await expect(page).toHaveURL(`/machines/${one.id}/findings?findings=fixed`);
	await expect(items.first()).toHaveText(
		/CVE-2.*Fixed on 24 Dec 2025\s+Not confirmed: web-02 stopped reporting\s+Vulnerable before: openssl/
	);
	await detail(page).getByRole('button', { name: 'nginx · 11 Findings', exact: true }).click();
	await expect(items.nth(2)).toContainText('Not confirmed: web-02 stopped reporting');
	await expectSeen(detail(page).getByText(/^A report showed that no vulnerable version/));
	// The number of the tab counts only what the Machine has now.
	await expect(detail(page).getByRole('link', { name: 'Findings, 1', exact: true })).toBeVisible();
	await button('Confirmed 11').click();
	await detail(page).getByRole('button', { name: 'linux · 11 Findings', exact: true }).click();
	await expect(items.first()).toContainText('Confirmed on 24 Dec');
	expect(server.machines.known.asked.at(-1)).toBe(
		'findings/page?source_package=linux&group=high&state=confirmed'
	);

	await button('Now').click();
	await expect(page).toHaveURL(`/machines/${one.id}/findings`);
	// The address of a row on the page Findings opens the same list.
	await page.goto(`/machines/${one.id}/findings?findings=fixed`);
	await expect(button('Fixed 12')).toHaveAttribute('aria-pressed', 'true');
	server.machines.known.findings.set(one.id, {});
	await page.reload();
	await expectSeen(
		detail(page).getByText('No Finding of this Machine waits for its confirmation.')
	);
});

test('a package that somebody removed is not an installed one', async ({ page, server }) => {
	const one = machine('web-01');
	server.machines.all = [one];
	server.machines.reports.set(one.id, report());
	server.machines.assessments.set(one.id, assessment({ finding_count: 1 }));
	const nginx = { name: 'nginx', version: '1.24-2', architecture: 'amd64' };
	const restart = {
		needs: 'service_restart',
		services: ['nginx'],
		others: [],
		is_old_kernel: false
	} as const;
	const removed = finding('CVE-1', {
		state: 'restart_needed',
		fix: 'installed',
		packages: [],
		removed_packages: [nginx],
		restart: { ...restart, services: ['nginx'], others: [] },
		old_versions: ['1.24-2']
	});
	server.machines.known.findings.set(one.id, { high: { nginx: [removed] } });
	await page.goto(`/machines/${one.id}/findings`);
	const item = detail(page).getByRole('list', { name: /^High/ }).getByRole('listitem');
	await expect(item).toHaveText(
		/Restart needed\s+Restart nginx\s+Removed: nginx 1\.24-2\s+Still in use: 1\.24-2$/
	);
	await expect(item).not.toContainText('Installed:');
});
