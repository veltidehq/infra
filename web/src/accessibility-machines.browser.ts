// Browser tests: WCAG rules, the lime button and the Tab order on each state of the page Machines, in both themes.
import type { Page } from '@playwright/test';
import { expectNoFailure, tabThrough, useTheme, windows } from './accessibility';
import {
	type Server,
	administrator,
	answers,
	countLimeButtons,
	expect,
	hold,
	test
} from './built-interface';
import { assessment, oldKernel, restartOf } from './findings';
import { NOW } from './join-proofs';
import {
	type Report,
	askedAbout,
	inConflict,
	installed,
	letTimePass,
	machine,
	report,
	reportedAgo
} from './machines';

const longest = 'a'.repeat(64);
const start = [
	'Skip to the list',
	'Skip to the detail',
	'Home',
	'Findings',
	'Machines',
	'History',
	'Settings',
	'Local account Administrator'
];

/** Each part of a report that can be missing. */
const allGaps: Report['gaps'] = [
	{ part: 'next_kernel', reason: 'own_choice' },
	{ part: 'services', reason: 'no_systemd' },
	{ part: 'packages', reason: 'unsupported_system' },
	{ part: 'updates', reason: 'unsupported_system' },
	{ part: 'snaps', reason: 'failed' },
	{ part: 'old_versions', reason: 'other' }
];

const list = (page: Page) => page.locator('section#list');
const rows = (page: Page) => list(page).getByRole('listitem');
const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true });
// With a key, because a button below the mouse has another colour.
async function press(page: Page, name: string) {
	await button(page, name).focus();
	await page.keyboard.press('Enter');
}

/** A Machine that joins while the page is open. The clock goes on, because axe needs its timers. */
async function join(page: Page, server: Server, name: string) {
	server.machines.all.push(machine(name));
	await letTimePass(page);
}

for (const theme of ['light', 'dark']) {
	for (const { name, ...size } of windows) {
		test.describe(`${theme}, ${name}`, () => {
			const expectState = async (page: Page, state: string, limeButtons: number) => {
				await expectNoFailure(page, state);
				expect(await countLimeButtons(page), state).toBe(limeButtons);
				const width = await page.evaluate(() => document.documentElement.scrollWidth);
				expect(width, state).toBe(size.width);
			};

			test.beforeEach(async ({ page }) => {
				await page.setViewportSize(size);
				await useTheme(page, theme);
				await page.clock.install({ time: new Date(NOW) });
			});

			test('WCAG 2.2 AA: from no Machine to the first one', async ({ page, server }) => {
				await page.goto('/machines');
				await expect(page.getByText('No Machines yet.')).toBeVisible();
				await expectState(page, 'the two steps', 1);
				await press(page, 'Create a proof to join');
				await expect(page.locator('input[type="datetime-local"]')).toBeVisible();
				await expectState(page, 'the form', 1);
				await press(page, 'Create');
				await expect(button(page, 'Done')).toBeVisible();
				await expectState(page, 'the command', 1);
				await join(page, server, longest);
				await expect(rows(page)).toHaveCount(1);
				await expectState(page, 'the first Machine beside the command', 1);
				await press(page, 'Done');
				await expect(button(page, 'Add a Machine')).toBeFocused();
				await expectState(page, 'the first Machine', 0);
			});

			test('WCAG 2.2 AA: a list with Machines', async ({ page, server }) => {
				server.machines.all = [machine('web-01'), machine(longest)];
				await page.goto('/machines');
				await expect(rows(page)).toHaveCount(2);
				// Below 1024px, only the list is there until a row opens.
				const stops = size.width < 1024 ? start.filter((name) => !/detail/.test(name)) : start;
				const joined = 'Joined on 9 March 2026, 14:30';
				const links = [`web-01 ${joined}`, `${longest} ${joined}`];
				const fields = ['State', 'Find a name or system'];
				expect(await tabThrough(page)).toEqual([...stops, ...fields, ...links, 'Add a Machine']);
				await join(page, server, 'web-02');
				await expect(button(page, 'Update the list')).toBeVisible();
				await expectState(page, 'the line for a new Machine', 0);
				await page.reload();
				await expect(rows(page)).toHaveCount(3);
				await join(page, server, 'web-03');
				await expect(button(page, 'Update the list')).toBeVisible();
				links.push(`web-02 ${joined}`);
				const withLine = [...stops, ...fields, 'Update the list', ...links, 'Add a Machine'];
				expect(await tabThrough(page)).toEqual(withLine);

				await press(page, 'Add a Machine');
				await expect(button(page, 'Close')).toBeVisible();
				await expectState(page, 'the steps beside the list', 1);
				// The title has the focus.
				expect(await tabThrough(page)).toEqual(['Create a proof to join', 'Close']);
				server.session = { ...administrator, is_recent: false };
				await press(page, 'Create a proof to join');
				await expect(page.getByLabel('Password')).toBeVisible();
				await expectState(page, 'an old sign-in', 1);
			});

			test('WCAG 2.2 AA: Machines that do not report', async ({ page, server }) => {
				const silent = reportedAgo(machine('web-01'), 5);
				const never = { ...machine(longest), is_reporting: false };
				server.machines.all = [silent, never, reportedAgo(machine('web-03'), 1)];
				server.machines.reports.set(silent.id, report());
				await page.goto('/machines');
				await expect(rows(page)).toHaveCount(3);
				await expectState(page, 'both groups and the badge', 0);
				await page.goto(`/machines/${silent.id}`);
				await expect(page.getByText('What you see is from then.')).toBeVisible();
				await expectState(page, 'the page of a Machine that does not report', 0);
				await page.goto(`/machines/${never.id}?q=aaa`);
				await expect(page.getByText('This Machine never sent a report.')).toBeVisible();
				await expectState(page, 'a Machine that never reported', 0);
				await page.goto('/machines?q=nothing');
				await expect(button(page, 'Clear search')).toBeVisible();
				await expectState(page, 'no match', 0);
			});

			test('WCAG 2.2 AA: each group, and an old kernel', async ({ page, server }) => {
				const ended = { is_release_ended: true, restart: oldKernel };
				const all = [
					{ restart: restartOf({ needs: 'no_safe_restart', others: [longest] }) },
					ended,
					{ update_count: 3 },
					{},
					{ update_count: null },
					{ state: 'no_data', finding_count: null }
				] as const;
				server.machines.all = all.map((_, place) => reportedAgo(machine(`web-${place}`), 1));
				for (const [place, change] of all.entries())
					server.machines.assessments.set(server.machines.all[place]!.id, assessment(change));
				await page.goto('/machines');
				await expect(rows(page)).toHaveCount(all.length);
				await expectState(page, 'four groups', 0);
				const second = server.machines.all[1]!;
				server.machines.reports.set(second.id, report({ other_kernels: [longest, '6.8.0-71'] }));
				await page.goto(`/machines/${second.id}`);
				await expect(page.getByText('Other installed kernels')).toBeVisible();
				await expectState(page, 'the Overview with an old kernel', 0);
			});

			test('WCAG 2.2 AA: the page of a Machine', async ({ page, server }) => {
				const [first, second, third] = [machine('web-01'), machine(longest), machine('new')];
				server.machines.all = [first, second, third];
				const packages = [
					installed(longest, { origins: [], not_assessed: 'unknown_source' }),
					...Array.from({ length: 40 }, (_, number) =>
						installed(`lib${number}`, { is_held: true, offered_version: '2.0-1' })
					)
				];
				const not_assessed: Report['not_assessed'] = [{ reason: 'unknown_source', count: 1 }];
				const old_versions: Report['old_versions'] = [
					{
						package: longest,
						architecture: 'amd64',
						version: '1.0-0',
						restart: restartOf({ needs: 'reboot', services: ['systemd'], others: [longest] })
					}
				];
				server.machines.reports.set(first.id, report({ packages, not_assessed, old_versions }));
				server.machines.reports.set(
					second.id,
					report({
						next_kernel: null,
						services: null,
						packages: null,
						snaps: null,
						old_versions: null,
						gaps: allGaps,
						cannot_update: 'image_based',
						repository_version: '2023.12.20261219'
					})
				);
				await page.goto(`/machines/${first.id}`);
				const tables = page.locator('main').getByRole('region');
				await expect(tables).toHaveCount(3);
				await expectState(page, 'a Machine with a report', 0);
				// The keyboard reaches each box, and its ring is there.
				await tables.nth(1).focus();
				await tables.last().scrollIntoViewIfNeeded();
				expect(await tabThrough(page)).toEqual([expect.stringMatching(/^PackageVersion/)]);
				await expectState(page, 'the packages', 0);

				await page.goto(`/machines/${second.id}`);
				await expect(page.getByText(/^Infra does not know the services/)).toBeVisible();
				await expect(page.getByText(/^Infra can read this system/)).toBeVisible();
				await expectState(page, 'a Machine without most of its parts', 0);
				await page.goto(`/machines/${third.id}`);
				await expect(page.getByText(/^There is no report yet/)).toBeVisible();
				await expectState(page, 'no report yet', 0);
				const held = hold(answers.databaseDown);
				server.machines.inventoryAnswer = held.answer;
				await page.goto(`/machines/${third.id}`);
				await expect(page.locator('main [aria-hidden=true] div:empty').first()).toBeVisible();
				await expectState(page, 'the skeleton of a Machine', 0);
				held.release();
				await expect(button(page, 'Try again')).toBeVisible();
				await expectState(page, 'no useful answer about a Machine', 0);
				server.machines.inventoryAnswer = undefined;
				await page.goto(`/machines/${crypto.randomUUID()}`);
				await expect(page.getByText('Infra did not find this.')).toBeVisible();
				await expectState(page, 'an unknown Machine', 0);
			});

			test('WCAG 2.2 AA: a Machine that somebody revokes and removes', async ({ page, server }) => {
				const [first, second] = [reportedAgo(machine(longest), 1), machine('web-02')];
				server.machines.all = [first, second];
				server.machines.reports.set(first.id, report());
				await page.goto(`/machines/${first.id}`);
				const more = page.locator('main').getByRole('button', { name: /^More/ });
				const choose = async (name: string) => {
					await more.focus();
					await page.keyboard.press('Enter');
					await page.getByRole('menuitem', { name }).focus();
					await page.keyboard.press('Enter');
					await expect(button(page, 'Cancel')).toBeVisible();
				};
				await more.focus();
				await page.keyboard.press('Enter');
				await expect(page.getByRole('menuitem')).toHaveCount(2);
				await expectState(page, 'the menu of a Machine', 0);
				await page.keyboard.press('Escape');
				await choose('Revoke the Agent');
				await expectState(page, 'the confirmation of Revoke', 0);
				server.machines.revokeAnswer = answers.databaseDown;
				await press(page, 'Confirm');
				await expect(button(page, 'Try again')).toBeVisible();
				await expectState(page, 'a revocation that failed', 0);
				server.machines.revokeAnswer = undefined;
				await press(page, 'Try again');
				await expect(page.getByText(/^This Agent was revoked on/)).toBeFocused();
				await expectState(page, 'the page of a revoked Machine', 0);
				await choose('Remove the Machine');
				await expectState(page, 'the confirmation of Remove', 0);
				await page.goto('/machines');
				await expect(rows(page).first()).toContainText('Agent revoked on');
				server.machines.remove(second.id);
				await letTimePass(page);
				await expect(rows(page).last()).toContainText('Removed');
				await expectState(page, 'a revoked and a removed Machine in the list', 0);
			});

			test('WCAG 2.2 AA: a Machine whose identity two Agents use', async ({ page, server }) => {
				const [first, second] = [reportedAgo(machine(longest), 5), machine('web-02')];
				server.machines.all = [inConflict(first), inConflict(second)];
				server.machines.reports.set(first.id, report());
				await page.goto('/machines');
				await expect(rows(page).getByText('Two Agents use this identity')).toHaveCount(2);
				await expectState(page, 'two Machines in conflict in the list', 0);
				// On a wide window, the open row has another background.
				await page.goto(`/machines/${first.id}`);
				await expect(page.locator('main ol')).toBeVisible();
				await expect(page.getByText('What you see is from then.')).toBeVisible();
				await expectState(page, 'the page of a Machine in conflict with old facts', 0);
				await page.goto(`/machines/${second.id}`);
				await expect(page.locator('main ol')).toBeVisible();
				await expectState(page, 'the page of a Machine in conflict without a report', 0);
			});

			test('WCAG 2.2 AA: a Machine that is possibly an old one', async ({ page, server }) => {
				const old = reportedAgo(machine(longest), 5);
				const [first, second] = [machine('web-10'), machine(longest)];
				server.machines.all = [old, askedAbout(first, old), askedAbout(second, old)];
				server.machines.reports.set(first.id, report());
				await page.goto('/machines');
				const question = `Is this the new ${longest}?`;
				await expect(rows(page).getByText(question)).toHaveCount(2);
				await expectState(page, 'two questions in the list', 0);
				await page.goto(`/machines/${first.id}`);
				await expect(button(page, 'Yes, continue its record')).toBeVisible();
				await expect(page.locator('main dl')).toBeVisible();
				await expectState(page, 'the question on the page', 0);
				server.machines.continueAnswer = answers.databaseDown;
				await press(page, 'Yes, continue its record');
				await expect(page.getByRole('alert')).toBeVisible();
				await expectState(page, 'an answer that failed', 0);
				server.session = { ...administrator, roles: [] };
				server.machines.answer = server.machines.list;
				await page.goto(`/machines/${second.id}`);
				await expect(page.getByText(/^Somebody who can manage Machines/)).toBeVisible();
				await expectState(page, 'the question without the right', 0);
			});

			test('WCAG 2.2 AA: no right, no answer yet and a failure', async ({ page, server }) => {
				server.session = { ...administrator, roles: [] };
				server.machines.answer = server.machines.list;
				await page.goto('/machines');
				await expect(page.getByText('Ask an Administrator to add one.')).toBeVisible();
				await expectState(page, 'no Machine and no right', 0);
				server.machines.all = [machine('web-01')];
				await page.goto('/machines');
				await expect(rows(page)).toHaveCount(1);
				await expectState(page, 'a Machine and no right', 0);

				server.session = { ...administrator };
				const held = hold(answers.databaseDown);
				server.machines.answer = held.answer;
				await page.goto('/machines');
				await expect(list(page).locator('[aria-hidden=true] div:empty').first()).toBeVisible();
				await expectState(page, 'the skeleton', 0);
				held.release();
				await expect(button(page, 'Try again')).toBeVisible();
				await expectState(page, 'no useful answer', 0);
			});
		});
	}
}
