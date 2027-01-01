// Browser tests: Home without one of its answers, after a later failure, and without a session.
import type { Page } from '@playwright/test';
import { known, risk } from './all-findings';
import {
	type Server,
	administrator,
	answers,
	countLime,
	expect,
	expectSeen,
	test
} from './built-interface';
import { NOW } from './join-proofs';
import { letTimePass, machine, reportedAgo } from './machines';
import { plantHome } from './pretend-home';

const MINUTE = 60_000;
const list = (page: Page) => page.locator('section#list');
const sentence = (page: Page) => list(page).locator('header').getByRole('paragraph');
const attention = (page: Page) => list(page).getByRole('list', { name: 'Needs attention' });
const toCheck = (page: Page) => list(page).getByRole('list', { name: 'Machines to check' });
const numbers = (page: Page) => list(page).getByRole('list', { name: 'Open Findings' });
const lime = (page: Page) => page.locator('section#list, main').locator('a, button');
const badge = (page: Page, name: string) =>
	page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name, exact: true });

const good = (name: string) => reportedAgo(machine(name), 1);
const silent = (name: string, hours = 5) => reportedAgo(machine(name), hours);

/** Three vulnerabilities that need attention, two that do not, and two Machines to check. */
function plant(server: Server) {
	plantHome(
		server,
		[silent('edge-07'), good('web-01'), good('web-02'), silent('db-01', 72)],
		[
			known('CVE-1', { severity: 'critical', is_exploited: true, on: ['web-01', 'web-02'] }),
			known('CVE-2', { severity: 'high', is_exploited: true, source: 'sudo', fix: 'held' }),
			known('CVE-3', { severity: 'critical', source: 'linux', fix: 'held' }),
			// Two vendors give two severities, and each Finding counts with its own one.
			known('CVE-4', { severity: 'high', source: 'curl' }),
			known('CVE-4', { severity: 'low', source: 'curl', on: ['web-02'] }),
			known('CVE-5', { severity: 'low', accepted: { 'web-01': risk() } })
		]
	);
}

async function openWithClock(page: Page) {
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	await page.clock.pauseAt(start + 1000);
	await page.goto('/');
}

test('without the Findings, the Machines are there, and Try again brings the rest', async ({
	page,
	server
}) => {
	plant(server);
	server.allFindings.summaryAnswer = answers.databaseDown;
	await page.goto('/');
	const alert = list(page).getByRole('alert');
	await expect(alert).toHaveText('Infra cannot show the Findings.');
	await expect(sentence(page)).toHaveText('2 Machines need a check.');
	await expect(toCheck(page).getByRole('listitem')).toHaveCount(2);
	// The badge does not need this answer.
	await expectSeen(badge(page, 'Findings, 3 need attention'));
	expect(await countLime(lime(page))).toBe(1);
	server.allFindings.summaryAnswer = undefined;
	await list(page).getByRole('button', { name: 'Try again' }).click();
	await expect(attention(page).getByRole('listitem')).toHaveCount(3);
	await expect(alert).toHaveCount(0);
	await expect(page.getByRole('heading', { level: 1, name: 'Home' })).toBeFocused();
});

test('without the Machines, the Findings are there, and nothing looks good', async ({
	page,
	server
}) => {
	plantHome(server, [good('web-01')], [known('CVE-1')]);
	server.machines.answer = answers.databaseDown;
	await page.goto('/');
	await expect(list(page).getByRole('alert')).toHaveText('Infra cannot show the Machines.');
	await expect(sentence(page)).toHaveText('No vulnerability needs attention.');
	await expect(page.getByText(/Nothing needs you/)).toHaveCount(0);
	await expect(numbers(page)).toBeVisible();
	server.machines.answer = undefined;
	await list(page).getByRole('button', { name: 'Try again' }).click();
	await expect(sentence(page)).toContainText('Nothing needs you today.');
});

test('a later failure keeps the last answer', async ({ page, server }) => {
	plant(server);
	await openWithClock(page);
	await expect(attention(page).getByRole('listitem')).toHaveCount(3);
	server.allFindings.summaryAnswer = server.machines.answer = answers.databaseDown;
	await letTimePass(page, MINUTE);
	await expect(attention(page).getByRole('listitem')).toHaveCount(3);
	await expect(sentence(page)).toContainText('3 vulnerabilities');
	await expect(list(page).getByRole('alert')).toHaveCount(0);
});

test('Home asks for its numbers one time in a minute', async ({ page, server }) => {
	plant(server);
	await openWithClock(page);
	await expect(attention(page)).toBeVisible();
	const asked = () => server.allFindings.asked.filter((one) => one === 'summary?').length;
	expect(asked()).toBe(1);
	const ofData = server.data.asked;
	await letTimePass(page, MINUTE);
	await expect.poll(asked).toBe(2);
	expect(server.data.asked - ofData).toBeLessThanOrEqual(1);
});

test('without a session or a right, Home shows nothing', async ({ page, server }) => {
	plant(server);
	await openWithClock(page);
	await expect(attention(page)).toBeVisible();
	server.session = undefined;
	await letTimePass(page, MINUTE);
	await expect(page.getByText('Your session ended.')).toBeVisible();
	await expect(page.getByText('CVE-1')).toHaveCount(0);

	server.session = { ...administrator, roles: [] };
	await page.reload();
	await expect(list(page).getByRole('alert').first()).toBeVisible();
	await expect(page.getByText(/\d (vulnerabilit|Machine|Finding)/)).toHaveCount(0);
});
