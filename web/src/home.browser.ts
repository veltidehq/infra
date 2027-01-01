// Browser tests: the list column of Home: its sentence, its first rows, the numbers of the open Findings, and what stays in place.
import type { Page } from '@playwright/test';
import { known, many, returned, risk } from './all-findings';
import { type Server, countLime, expect, expectSeen, test } from './built-interface';
import { assessment } from './findings';
import { NOW, useServerClock } from './join-proofs';
import { askedAbout, inConflict, letTimePass, machine, reportedAgo, revoked } from './machines';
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
const changed = (page: Page) => list(page).getByText('The list changed.', { exact: true });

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

test('Home says what needs somebody, and shows the first rows of both lists', async ({
	page,
	server
}) => {
	await useServerClock(page);
	plant(server);
	await page.goto('/');
	await expect(sentence(page)).toHaveText(
		'3 vulnerabilities need attention. 2 Machines need a check.'
	);
	await expect(attention(page).getByRole('listitem')).toHaveText([
		/^openssl CVE-1\s+Critical\s+Actively exploited\s+2 Machines$/,
		/^sudo CVE-2\s+High\s+Actively exploited\s+1 Machine$/,
		/^linux CVE-3\s+Critical\s+Blocked by a hold on the Machine\s+1 Machine$/
	]);
	await expect(toCheck(page).getByRole('listitem')).toHaveText([
		/^edge-07\s+Not reporting\. Last report 5 h ago\s*$/,
		/^db-01\s+Not reporting\. Last report 3 days ago\s*$/
	]);
	await expect(numbers(page).getByRole('listitem')).toHaveText([
		/^\s*Actively exploited\s+3 Findings$/,
		/^\s*Critical\s+3 Findings$/,
		/^\s*High\s+2 Findings$/,
		/^\s*Medium\s+0 Findings$/,
		/^\s*Low\s+1 Finding$/,
		/^\s*Negligible\s+0 Findings$/,
		/^\s*Unknown\s+0 Findings$/
	]);
	await expect(list(page).getByText('1 Accepted Finding is not in these numbers.')).toBeVisible();
	await expectSeen(badge(page, 'Findings, 3 need attention'));
	await expectSeen(badge(page, 'Machines, 2 need a check'));
	expect(await countLime(lime(page))).toBe(1);
	expect(
		await countLime(list(page).getByRole('link', { name: 'Review all 3 vulnerabilities' }))
	).toBe(1);
	// The badge has its number from the same answer.
	expect(server.allFindings.asked).not.toContain('by-vulnerability?state=needs_attention');
});

test('when only Machines are left, the lime action is about them', async ({ page, server }) => {
	plantHome(server, [good('web-01'), silent('edge-07')], [known('CVE-1')]);
	await page.goto('/');
	await expect(sentence(page)).toHaveText(
		'No vulnerability needs attention. 1 Machine needs a check.'
	);
	await expect(attention(page)).toHaveCount(0);
	const check = list(page).getByRole('link', { name: 'Check 1 Machine' });
	expect(await countLime(check)).toBe(1);
	expect(await countLime(lime(page))).toBe(1);
});

test('a Machine to check says what is wrong and since when', async ({ page, server }) => {
	await useServerClock(page);
	const old = reportedAgo(machine('web-09', '2026-03-03T14:30:00.123456Z'), 1);
	const conflict = inConflict(good('web-02'), '2026-03-08T09:12:00.123456Z');
	const gone = revoked(good('web-03'));
	const never = { ...machine('web-04'), is_reporting: false };
	const again = askedAbout(good('web-09'), old);
	const sixth = silent('web-06');
	plantHome(server, [old, conflict, gone, never, again, silent('web-05'), sixth]);
	await page.goto('/');
	await expect(toCheck(page).getByRole('listitem')).toHaveText([
		/^web-02\s+Two Agents use this identity, since 8 Mar\s*$/,
		/^web-03\s+Agent revoked on 10 March 2026\s*$/,
		/^web-04\s+Not reporting\. No report since it joined\s*$/,
		/^web-09\s+Is this the new web-09\? Joined 9 Mar\s*$/,
		/^web-05\s+Not reporting\. Last report 5 h ago\s*$/
	]);
	await expectSeen(list(page).getByRole('link', { name: 'All 6 Machines to check' }));
});

test('many CVEs of one package are one row, which opens them in place', async ({
	page,
	server
}) => {
	plantHome(
		server,
		[good('web-01'), silent('edge-07')],
		many(12, { severity: 'critical', source: 'linux' })
	);
	await page.goto('/');
	// The first row that has a detail.
	await expectSeen(page.locator('main').getByRole('heading', { level: 2, name: 'edge-07' }));
	await expect(sentence(page)).toContainText('12 vulnerabilities need attention.');
	const row = attention(page).getByRole('button', { name: /^linux · 12 vulnerabilities/ });
	await row.click();
	const opened = attention(page).getByRole('link');
	await expect(opened).toHaveCount(12);
	expect(server.allFindings.asked.at(-1)).toMatch(
		/^by-vulnerability\?state=needs_attention&.*source_package=linux/
	);
	await opened.nth(1).click();
	await expect(page).toHaveURL('/?cve=CVE-2024-00002');
	await expect(opened.nth(1)).toHaveAttribute('aria-current', 'true');
});

test('a Finding that is back says so', async ({ page, server }) => {
	await useServerClock(page);
	plantHome(
		server,
		[good('web-01')],
		[known('CVE-1', { severity: 'critical', returned: { 'web-01': returned() } })]
	);
	await page.goto('/');
	await expect(attention(page).getByRole('listitem')).toContainText(
		'Back since 1 Mar: the accepted time ended.'
	);
});

test('only the first 5 rows are here, and accepted ones are not', async ({ page, server }) => {
	const sources = ['a', 'b', 'c', 'd', 'e', 'f'];
	plantHome(
		server,
		[good('web-01')],
		[
			...sources.map((source) => known(`CVE-${source}`, { severity: 'critical', source })),
			known('CVE-9', { severity: 'critical', is_exploited: true, accepted: { 'web-01': risk() } })
		]
	);
	await page.goto('/');
	await expect(sentence(page)).toContainText('6 vulnerabilities need attention.');
	await expect(attention(page).getByRole('listitem')).toHaveCount(5);
	await expect(attention(page)).not.toContainText('CVE-9');
	await expect(list(page).getByText('1 Accepted Finding is not in these numbers.')).toBeVisible();
});

test('no row moves before the person updates the list, and the numbers are the newest ones', async ({
	page,
	server
}) => {
	plantHome(
		server,
		[good('web-01'), silent('edge-07')],
		[known('CVE-2', { severity: 'critical' })]
	);
	await openWithClock(page);
	await expect(attention(page).getByRole('listitem')).toHaveText([/CVE-2/]);
	const top = async () => (await toCheck(page).boundingBox())?.y;
	const before = await top();
	plantHome(
		server,
		[silent('db-01'), ...server.machines.all],
		[
			known('CVE-1', { severity: 'critical', is_exploited: true }),
			known('CVE-2', { severity: 'critical', on: ['web-01', 'edge-07'] })
		]
	);
	await letTimePass(page, MINUTE);
	await expectSeen(changed(page));
	await expect(sentence(page)).toHaveText(
		'2 vulnerabilities need attention. 2 Machines need a check.'
	);
	await expectSeen(badge(page, 'Findings, 2 need attention'));
	await expect(attention(page).getByRole('listitem')).toHaveText([/CVE-2 .*2 Machines$/]);
	await expect(toCheck(page).getByRole('listitem')).toHaveText([/^edge-07/]);
	expect(await top()).toBe(before);
	await list(page).getByRole('button', { name: 'Update the list' }).click();
	await expect(attention(page).getByRole('listitem')).toHaveText([/CVE-1/, /CVE-2/]);
	await expect(toCheck(page).getByRole('listitem')).toHaveText([/^db-01/, /^edge-07/]);
	await expect(changed(page)).toHaveCount(0);
	await expect(page.getByRole('heading', { level: 1, name: 'Home' })).toBeFocused();
});

test('the all-clear waits until the person updates the rows from before', async ({
	page,
	server
}) => {
	plantHome(server, [good('web-01')], [known('CVE-1', { severity: 'critical' })]);
	await openWithClock(page);
	await expect(attention(page).getByRole('listitem')).toHaveCount(1);
	server.allFindings.findings = [];
	await letTimePass(page, MINUTE);
	await expect(sentence(page)).toHaveText(
		'No vulnerability needs attention. No Machine needs a check.'
	);
	await list(page).getByRole('button', { name: 'Update the list' }).click();
	await expect(sentence(page)).toHaveText('Nothing needs you today. This covers 1 Machine.');
});

test('at 320px the lists are first, then all Machines and the age of the facts', async ({
	page,
	server
}) => {
	await page.setViewportSize({ width: 320, height: 800 });
	const noData = assessment({ state: 'no_data', finding_count: null });
	plantHome(
		server,
		[{ ...good('a'.repeat(64)), assessment: noData }, good('web-01'), silent('edge-07')],
		[known('CVE-1', { severity: 'critical' })]
	);
	await page.goto('/');
	await expect(attention(page).getByRole('link')).not.toHaveAttribute('aria-current');
	const main = page.locator('main');
	await expect(main.getByRole('heading', { level: 2 })).toHaveText(['Across all Machines']);
	await expect(main.getByText('edge-07 silent for 5 h')).toBeVisible();
	const lists = (await list(page).boundingBox())!;
	expect((await main.boundingBox())!.y).toBeGreaterThanOrEqual(lists.y + lists.height);
	expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
});
