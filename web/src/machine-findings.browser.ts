// Browser tests: the tab Findings of a Machine, what each tab says about a Machine that is not assessed, and hostile text.
import type { Page } from '@playwright/test';
import {
	type Server,
	answers,
	countLimeButtons,
	expect,
	expectSeen,
	hold,
	test
} from './built-interface';
import { type OfMachine, assessment, finding, findings, waiting } from './findings';
import { NOW } from './join-proofs';
import { type Machine, letTimePass, machine, report, reportedAgo } from './machines';

const UNKNOWN =
	'Infra has no vulnerability data for this system. Its vulnerabilities are unknown, not absent.';
const MATCHING = 'Infra is matching its packages.';

const detail = (page: Page) => page.locator('main');
const tabs = (page: Page) =>
	detail(page).getByRole('navigation', { name: 'Parts of this Machine' });
const tab = (page: Page, name: string) => tabs(page).getByRole('link', { name, exact: true });
const says = (page: Page, words: string) => detail(page).getByText(words, { exact: true });
const group = (page: Page, name: string | RegExp) => detail(page).getByRole('list', { name });
const button = (page: Page, name: string | RegExp) => detail(page).getByRole('button', { name });

/** Opens this tab of a Machine with a report and these Findings. */
async function open(page: Page, server: Server, of: OfMachine, change = {}): Promise<Machine> {
	const one = machine('web-01');
	server.machines.all = [one, machine('web-02')];
	server.machines.reports.set(one.id, report());
	const finding_count = Object.values(of)
		.flatMap((packages) => Object.values(packages))
		.flat().length;
	server.machines.assessments.set(one.id, assessment({ finding_count, ...change }));
	server.machines.known.findings.set(one.id, of);
	await page.goto(`/machines/${one.id}/findings`);
	return one;
}

test('the tabs are links with their number, and a tab keeps the focus and the filter', async ({
	page,
	server
}) => {
	const one = await open(page, server, { high: { linux: findings(2317) } }, { update_count: 31 });
	await expect(tabs(page).getByRole('link')).toHaveText([
		'Overview',
		/^\s*Findings\s+2,317\s*$/,
		/Updates\s+31/
	]);
	await expect(tab(page, 'Findings, 2,317')).toHaveAttribute('aria-current', 'page');
	await expect(tab(page, 'Overview')).not.toHaveAttribute('aria-current');
	await page.goto(`/machines/${one.id}?state=reporting`);
	await tab(page, 'Findings, 2,317').click();
	await expect(page).toHaveURL(`/machines/${one.id}/findings?state=reporting`);
	await expect(tab(page, 'Findings, 2,317')).toBeFocused();
	await expect(page).toHaveTitle('web-01 - Machines - Infra');
	// Another filter stays on the same tab.
	await page.getByLabel('Find a name or system').fill('web');
	await expect(page).toHaveURL(`/machines/${one.id}/findings?state=reporting&q=web`);
	await tab(page, 'Updates, 31').click();
	await expect(page).toHaveURL(`/machines/${one.id}/updates?state=reporting&q=web`);
	await page.goBack();
	await expect(group(page, 'High 2,317')).toBeVisible();
	expect(await countLimeButtons(page)).toBe(0);
});

test('each Finding has its package, its severity, its fix and its date', async ({
	page,
	server
}) => {
	const packages = [
		{ name: 'openssl', version: '3.0.13-0ubuntu3', architecture: 'amd64' },
		{ name: 'libssl3t64', version: '3.0.13-0ubuntu3', architecture: 'amd64' }
	];
	await open(page, server, {
		exploited: { sudo: [finding('CVE-2024-1', { is_exploited: true, severity: 'low', score: 3 })] },
		high: { openssl: [finding('CVE-2024-2', { packages, fix: 'held' })] },
		medium: {
			curl: [finding('CVE-2024-3', { severity: 'medium', fix: 'not_in_sources' })],
			tar: [finding('CVE-2024-4', { severity: 'medium', fix: 'not_released' })]
		},
		unknown: { vim: [finding('CVE-2024-5', { severity: 'unknown', score: null, fix: 'refused' })] }
	});
	const row = (list: string, place = 0) => group(page, list).getByRole('listitem').nth(place);
	const headings = detail(page).getByRole('heading', { level: 3 });
	await expect(headings).toHaveText([
		/Actively exploited\s*1/,
		/High\s*1/,
		/Medium\s*2/,
		/Unknown\s*1/
	]);
	const since = 'Open since 23 Dec';
	const texts = [
		[
			row('Actively exploited 1'),
			['sudo', 'CVE-2024-1', 'Low', 'CVSS 3.0', 'Actively exploited', 'Update available', since]
		],
		[
			row('High 1'),
			['openssl', 'CVE-2024-2', 'High', 'CVSS 7.8', 'Blocked by a hold on the Machine', since]
		],
		[row('Medium 2'), ['curl', 'CVE-2024-3', "Not in the Machine's package sources", since]],
		[row('Medium 2', 1), ['tar', 'CVE-2024-4', 'Not released yet', since]],
		[row('Unknown 1'), ['vim', 'CVE-2024-5', 'Unknown', 'The vendor will not fix this', since]]
	] as const;
	for (const [one, words] of texts) for (const word of words) await expect(one).toContainText(word);
	await expect(row('High 1')).toContainText(
		'Installed: openssl 3.0.13-0ubuntu3, libssl3t64 3.0.13-0ubuntu3'
	);
	await expect(row('Unknown 1')).not.toContainText('CVSS');
	await expectSeen(
		detail(page).getByText(/^In each group, the package with the highest severity is first\./)
	);
	// Without an ended one, there is nothing to choose.
	await expect(detail(page).getByText(/Fixed|Closed|Confirmed/)).toHaveCount(0);
});

test('more than 10 Findings of a package are one row that opens its pages', async ({
	page,
	server
}) => {
	const many = [...findings(18), ...findings(60, { fix: 'not_released' }).slice(18)];
	await open(page, server, {
		high: { linux: many, openssl: findings(10) },
		low: { linux: findings(11) }
	});
	const row = button(page, 'linux · 60 Findings · an update fixes 18');
	await expect(group(page, 'High 70').getByRole('listitem')).toHaveCount(11);
	await expect(button(page, 'linux · 11 Findings · an update fixes all')).toBeVisible();
	await expect(row).toHaveAttribute('aria-expanded', 'false');
	const held = hold(answers.databaseDown);
	server.machines.known.pageAnswer = held.answer;
	await row.click();
	await expect(row).toHaveAttribute('aria-expanded', 'true');
	held.release();
	await expect(detail(page).getByRole('alert')).toHaveText('Infra cannot show these Findings.');
	server.machines.known.pageAnswer = undefined;
	await button(page, 'Try again').click();
	const opened = group(page, 'linux · 60 Findings · an update fixes 18').getByRole('listitem');
	await expect(opened).toHaveCount(25);
	await expect(detail(page).getByRole('alert')).toHaveCount(0);
	await button(page, 'Show more').click();
	await expect(opened).toHaveCount(50);
	await expect(opened.nth(25)).toBeFocused();
	await button(page, 'Show more').click();
	await expect(opened).toHaveCount(60);
	await expect(opened.nth(50)).toBeFocused();
	await expect(button(page, 'Show more')).toHaveCount(0);
	const asked = server.machines.known.asked
		.filter((one) => one.startsWith('findings/page'))
		.slice(-3);
	expect(asked).toEqual([
		'findings/page?source_package=linux&group=high',
		'findings/page?source_package=linux&group=high&cursor=4.CVE-2024-00025',
		'findings/page?source_package=linux&group=high&cursor=4.CVE-2024-00050'
	]);
	// Closed and open again, it keeps its rows.
	await row.click();
	await expect(opened).toHaveCount(0);
	await row.click();
	await expect(opened).toHaveCount(60);
});

test('an open row starts again after a new evaluation, and no Finding is there two times', async ({
	page,
	server
}) => {
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	await page.clock.pauseAt(start + 1000);
	const one = await open(page, server, { exploited: { linux: findings(40) } });
	await button(page, /^linux · 40 Findings/).click();
	const opened = group(page, /^linux · /).getByRole('listitem');
	await expect(opened).toHaveCount(25);
	// The first one has a lower severity now, so the next page has it again. The number stays.
	const moved = [...findings(40).slice(1), finding('CVE-2024-00001', { severity: 'low' })];
	server.machines.known.findings.set(one.id, { exploited: { linux: moved } });
	await button(page, 'Show more').click();
	await expect(opened).toHaveCount(40);
	server.machines.known.findings.set(one.id, { exploited: { linux: findings(30) } });
	server.machines.assessments.set(one.id, assessment({ finding_count: 30 }));
	await letTimePass(page);
	await expect(button(page, /^linux · 30 Findings/)).toHaveAttribute('aria-expanded', 'false');
	await expect(opened).toHaveCount(0);
	await button(page, /^linux · 30 Findings/).click();
	await expect(opened).toHaveCount(25);
});

test('without the offered updates, the page does not say too much about a fix', async ({
	page,
	server
}) => {
	const of = { high: { openssl: findings(1, { fix: 'not_in_sources' }) } };
	const words = detail(page).getByText(/^Infra does not know the offered updates of this Machine/);
	await open(page, server, of, { update_count: null });
	await expectSeen(words);
	await open(page, server, of);
	await expect(group(page, 'High 1')).toBeVisible();
	await expect(words).toHaveCount(0);
});

test('a Machine without vulnerability data never looks good', async ({ page, server }) => {
	for (const [state, words] of [
		['no_data', UNKNOWN],
		[
			'no_packages',
			'Infra does not know the packages of this Machine. Its vulnerabilities are unknown, not absent.'
		]
	] as const) {
		const one = await open(page, server, {}, { state, finding_count: null, update_count: null });
		await expect(tabs(page).getByRole('link')).toHaveText(['Overview', 'Findings', 'Updates']);
		await expectSeen(says(page, words));
		await expectSeen(says(page, 'Without an answer, there is no list here.'));
		await expect(detail(page).getByText(/No Findings/)).toHaveCount(0);
		for (const path of ['', '/updates']) {
			await page.goto(`/machines/${one.id}${path}`);
			await expectSeen(says(page, words));
		}
		await page.goto('/machines?state=not-assessed');
		// The other Machine did not report yet.
		const rows = page.locator('section#list').getByRole('list', { name: 'Not assessed 2' });
		await expect(rows.getByRole('listitem').first()).toContainText('web-01');
	}
	// What Infra knew before stays, with its number.
	await open(page, server, { high: { openssl: findings(2) } }, { state: 'no_data' });
	await expect(tab(page, 'Findings, 2')).toBeVisible();
	await expectSeen(says(page, UNKNOWN));
	await expectSeen(detail(page).getByText(/^These Findings are from an earlier match\./));
});

test('an assessed Machine without Findings says what this means', async ({ page, server }) => {
	await open(page, server, {});
	await expect(tab(page, 'Findings, 0')).toBeVisible();
	await expectSeen(says(page, 'No Findings in the packages that Infra assesses.'));
	await expect(detail(page).getByText(/unknown, not absent/)).toHaveCount(0);
});

test('a Machine says that its match runs, and then shows its Findings', async ({
	page,
	server
}) => {
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	await page.clock.pauseAt(start + 1000);
	const one = await open(page, server, {}, waiting);
	await expectSeen(says(page, MATCHING));
	await expectSeen(says(page, 'The Findings come after the first match.'));
	await expect(tabs(page).getByRole('link')).toHaveText(['Overview', 'Findings', 'Updates']);
	await expect(detail(page).getByText(/No Findings/)).toHaveCount(0);
	server.machines.assessments.set(one.id, assessment({ finding_count: 1 }));
	server.machines.known.findings.set(one.id, { high: { openssl: findings(1) } });
	await letTimePass(page);
	await expect(group(page, 'High 1').getByRole('listitem')).toHaveCount(1);
	await expect(says(page, MATCHING)).toHaveCount(0);
	// Without news, the page asks one time in each minute.
	const asked = server.machines.known.asked.length;
	await letTimePass(page, 30_000);
	expect(server.machines.known.asked.length).toBe(asked);
	await letTimePass(page, 40_000);
	expect(server.machines.known.asked.length).toBe(asked + 1);
	// Without Infra, the rows stay.
	server.machines.known.answer = answers.databaseDown;
	await letTimePass(page, 66_000);
	await expect(group(page, 'High 1').getByRole('listitem')).toHaveCount(1);
	await expect(detail(page).getByRole('alert')).toHaveCount(0);
});

test('a Machine without a report, and one that does not report, say so on each tab', async ({
	page,
	server
}) => {
	const [fresh, silent] = [machine('new'), reportedAgo(machine('old'), 5)];
	server.machines.all = [fresh, silent];
	server.machines.reports.set(silent.id, report());
	server.machines.known.findings.set(silent.id, { high: { openssl: findings(1) } });
	for (const path of ['findings', 'updates']) {
		await page.goto(`/machines/${fresh.id}/${path}`);
		await expectSeen(detail(page).getByText(/^There is no report yet\./));
		await expect(says(page, MATCHING)).toHaveCount(0);
		await page.goto(`/machines/${silent.id}/${path}`);
		await expectSeen(says(page, 'Last report 5 h ago. What you see is from then.'));
	}
	await page.goto(`/machines/${silent.id}/findings`);
	await expect(group(page, 'High 1')).toBeVisible();
});

test('a first answer that fails gives an alert with Try again, and an unknown Machine is not found', async ({
	page,
	server
}) => {
	server.machines.known.answer = answers.databaseDown;
	const one = await open(page, server, { high: { openssl: findings(1) } });
	await expect(detail(page).getByRole('alert')).toHaveText('Infra cannot show the Findings.');
	server.machines.known.answer = undefined;
	await button(page, 'Try again').click();
	await expect(group(page, 'High 1')).toBeVisible();
	// The button with the focus went away.
	await expect(detail(page).getByRole('heading', { level: 2, name: 'web-01' })).toBeFocused();
	server.machines.remove(one.id);
	for (const path of ['findings', 'updates']) {
		await page.goto(`/machines/${one.id}/${path}`);
		await expectSeen(page.getByRole('heading', { level: 1, name: 'Infra did not find this.' }));
	}
});

test('hostile text is only text, and it breaks no narrow window', async ({ page, server }) => {
	await page.setViewportSize({ width: 320, height: 640 });
	const hostile = `<img src=x onerror="document.title=1"><script>document.title=1</script>${'a'.repeat(180)}`;
	const packages = [1, 2].map(() => ({ name: hostile, version: hostile, architecture: hostile }));
	await open(page, server, {
		high: {
			[hostile]: [finding('CVE-2024-1', { packages })],
			[`${hostile}b`]: findings(11, { packages })
		}
	});
	const rows = detail(page).getByRole('list', { name: 'High 12' }).getByRole('listitem');
	await expect(rows.first()).toContainText(hostile);
	await button(page, /11 Findings/).click();
	await expect(rows).toHaveCount(13);
	await expect(page.locator('main img, main script')).toHaveCount(0);
	await expect(page).toHaveTitle('web-01 - Machines - Infra');
	expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
});
