// Browser tests: the list by CVE of the page Findings, its groups, its collapsed rows, its pages, and an open list that changes.
import type { Page } from '@playwright/test';
import { type Known, assessed, known, many } from './all-findings';
import { type Server, answers, expect, expectSeen, hold, test } from './built-interface';
import { NOW } from './join-proofs';
import { letTimePass } from './machines';

const list = (page: Page) => page.locator('section#list');
const rows = (page: Page) => list(page).getByRole('listitem');
const headings = (page: Page) => list(page).getByRole('heading', { level: 2 });
const pager = (page: Page) => list(page).getByRole('navigation', { name: 'Pages' });
const changed = (page: Page) => list(page).getByText('The list changed.', { exact: true });
const update = (page: Page) => list(page).getByRole('button', { name: 'Update the list' });
const title = (page: Page) => page.getByRole('heading', { level: 1, name: 'Findings' });
const MINUTE = 60_000;

const names = ['web-01', 'web-02', 'web-03', 'db-01'];

function plant(server: Server, ...findings: Known[]) {
	server.allFindings.machines = names.map((name) => assessed(name));
	server.allFindings.findings = findings;
}

async function openWithClock(page: Page, path = '/findings') {
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	await page.clock.pauseAt(start + 1000);
	await page.goto(path);
}

test('the groups are in the order of the page, and the page says it in words', async ({
	page,
	server
}) => {
	const of = (id: string, severity: Known['severity'], change: Partial<Known> = {}) =>
		known(id, { severity, ...change });
	plant(
		server,
		of('CVE-1', 'unknown', { score: null }),
		of('CVE-2', 'negligible'),
		of('CVE-3', 'low'),
		of('CVE-4', 'medium'),
		of('CVE-5', 'high', { source: 'curl', on: names }),
		of('CVE-5', 'high', { source: 'curl', on: ['db-01'], fix: 'held' }),
		of('CVE-6', 'high'),
		of('CVE-7', 'critical'),
		of('CVE-8', 'low', { is_exploited: true, source: 'sudo', on: names.slice(0, 2) }),
		of('CVE-9', 'critical', { is_exploited: true })
	);
	await page.goto('/findings');
	await expect(headings(page)).toHaveText([
		'Actively exploited 2',
		'Critical 1',
		'High 2',
		'Medium 1',
		'Low 1',
		'Negligible 1',
		'Unknown 1'
	]);
	// A higher severity first, then more Machines. Only the first group has the severity on each row.
	await expect(rows(page)).toHaveText([
		/^openssl CVE-9\s+Critical\s+Update available 1 Machine$/,
		/^sudo CVE-8\s+Low\s+Update available 2 Machines$/,
		/^openssl CVE-7\s+Update available 1 Machine$/,
		/^curl CVE-5\s+Update available · 1 blocked by a hold 4 Machines$/,
		/^openssl CVE-6 /,
		/^openssl CVE-4 /,
		/^openssl CVE-3 /,
		/^openssl CVE-2 /,
		/^openssl CVE-1 /
	]);
	await expectSeen(
		list(page).getByText(
			'Actively exploited first, then the severity, then the number of Machines.',
			{ exact: true }
		)
	);
	await expectSeen(
		list(page).getByText('9 vulnerabilities on 4 Machines. 3 need attention.', { exact: true })
	);
	await expect(pager(page)).toHaveCount(0);
	await expect(list(page).getByRole('list')).toHaveCount(7);
	await expect(list(page).getByRole('list', { name: 'Critical 1' })).toBeVisible();
});

test('a text of a Machine is only text, and many packages are a number', async ({
	page,
	server
}) => {
	const sources = ['<b>a</b>', 'b', 'c', 'd', 'e'];
	plant(server, ...sources.map((source) => known('CVE-1', { source })));
	await page.goto('/findings');
	await expect(rows(page)).toHaveText(/^<b>a<\/b>, b, c and 2 more CVE-1 /);
});

test('11 vulnerabilities of a package are one row that opens pages of 25', async ({
	page,
	server
}) => {
	plant(
		server,
		...many(28, { source: 'linux', severity: 'medium' }),
		...many(2, { source: 'linux', severity: 'medium', fix: 'refused' }, 29),
		...many(10, { source: 'openssl', severity: 'medium' }, 50)
	);
	await page.goto('/findings');
	const button = list(page).getByRole('button', {
		name: 'linux · 30 vulnerabilities · an update fixes 28'
	});
	await expect(button).toHaveAttribute('aria-expanded', 'false');
	await expect(headings(page)).toHaveText(['Medium 40']);
	await expect(rows(page)).toHaveCount(11);
	await button.focus();
	await page.keyboard.press('Enter');
	await expect(button).toBeFocused();
	const inside = list(page).getByRole('list', { name: /^linux · 30/ });
	await expect(inside.getByRole('listitem')).toHaveCount(25);
	const next = list(page).getByRole('button', { name: 'Show more' });
	server.allFindings.openedAnswer = answers.databaseDown;
	await next.click();
	await expectSeen(list(page).getByText('Infra cannot show these vulnerabilities.'));
	await expect(inside.getByRole('listitem')).toHaveCount(25);
	server.allFindings.openedAnswer = undefined;
	await list(page).getByRole('button', { name: 'Try again' }).click();
	await expect(inside.getByRole('listitem')).toHaveCount(30);
	await expect(inside.getByRole('link').nth(25)).toBeFocused();
	await expect(next.or(list(page).getByRole('alert'))).toHaveCount(0);

	// The detail opens beside the row, which stays open.
	await inside.getByRole('link').first().click();
	await expect(page).toHaveURL('/findings/CVE-2024-00001');
	await expect(inside.getByRole('listitem')).toHaveCount(30);
	await expect(inside.getByRole('link').first()).toHaveAttribute('aria-current', 'true');
	await button.click();
	await expect(inside).toHaveCount(0);
	// Closed and open again, it keeps its rows.
	await button.click();
	await expect(inside.getByRole('listitem')).toHaveCount(30);
});

test('an open row has no CVE two times, and it starts again after other numbers', async ({
	page,
	server
}) => {
	const linux = (count: number, change: Partial<Known> = {}) =>
		many(count, { source: 'linux', severity: 'medium', is_exploited: true, ...change });
	plant(server, ...linux(30));
	await openWithClock(page);
	const button = list(page).getByRole('button', { name: /^linux · / });
	const inside = list(page)
		.getByRole('list', { name: /^linux · / })
		.getByRole('listitem');
	await button.click();
	await expect(inside).toHaveCount(25);
	// The first one has a lower severity now, so the next page has it again.
	server.allFindings.findings = [...linux(30).slice(1), ...linux(1, { severity: 'low' })];
	await list(page).getByRole('button', { name: 'Show more' }).click();
	await expect(inside).toHaveCount(29);
	await button.click();
	server.allFindings.findings = linux(12);
	await letTimePass(page, MINUTE);
	await expect(button).toHaveText(/linux · 12 vulnerabilities/);
	await button.click();
	await expect(inside).toHaveCount(12);
});

test('a page has 25 rows, and "more" opens the group alone', async ({ page, server }) => {
	const sources = Array.from({ length: 6 }, (_, place) => `package-${place}`);
	const high = sources.flatMap((source, place) => many(10, { source }, place * 10 + 1));
	plant(server, known('CVE-1', { severity: 'critical' }), ...high);
	await page.goto('/findings');
	await expect(rows(page)).toHaveCount(25);
	await expect(pager(page)).toContainText('Rows 1–25 of 61 · page 1 of 3');
	await expect(pager(page).getByRole('link', { name: 'Previous page' })).toBeDisabled();
	const more = list(page).getByRole('link', { name: '36 more High' });

	await pager(page).getByRole('link', { name: 'Next page' }).click();
	await expect(page).toHaveURL('/findings?page=2');
	await expect(pager(page)).toContainText('Rows 26–50 of 61 · page 2 of 3');
	await expect(headings(page)).toHaveText(['High 60']);
	await expect(title(page)).toBeFocused();
	await expect(list(page).getByRole('status').getByText('page 2 of 3')).toHaveCount(1);
	// Another filter is another list, so the number of its rows is the news.
	await list(page).getByLabel('Severity', { exact: true }).selectOption('Critical');
	await expect(list(page).getByRole('status').getByText('1 vulnerability')).toHaveCount(1);
	await page.goBack();
	await page.goBack();
	await expect(headings(page)).toHaveText(['Critical 1', 'High 60']);

	await more.click();
	await expect(page).toHaveURL('/findings?group=high');
	await expect(headings(page)).toHaveText(['High 60']);
	await expect(pager(page)).toContainText('Rows 1–25 of 60 · page 1 of 3');
	await expect(list(page).getByRole('link', { name: /more High/ })).toHaveCount(0);
	await expectSeen(list(page).getByText('Only the group High.'));
	await list(page).getByRole('button', { name: 'Show all groups' }).click();
	await expect(page).toHaveURL('/findings');
	await expect(headings(page)).toHaveCount(2);

	// A page after the last one is the last one.
	await page.goto('/findings?page=99');
	await expect(pager(page)).toContainText('Rows 51–61 of 61 · page 3 of 3');
	await expect(pager(page).getByRole('link', { name: 'Next page' })).toBeDisabled();
});

test('new numbers come in place, and another order waits for the person', async ({
	page,
	server
}) => {
	const [first, second] = [known('CVE-1', { on: ['web-01', 'web-02'] }), known('CVE-2')];
	plant(server, first, second);
	await openWithClock(page);
	await expect(rows(page)).toHaveText([/CVE-1 .* 2 Machines$/, /CVE-2 .* 1 Machine$/]);
	const top = async () => (await rows(page).first().boundingBox())?.y;
	const before = await top();

	first.on = names.slice(0, 3);
	await letTimePass(page, MINUTE);
	await expect(rows(page)).toHaveText([/CVE-1 .* 3 Machines$/, /CVE-2 .* 1 Machine$/]);
	await expect(changed(page).or(update(page))).toHaveCount(0);

	// CVE-2 would be the first one now, and CVE-3 is new.
	second.on = names;
	server.allFindings.findings.push(known('CVE-3', { severity: 'critical' }));
	await letTimePass(page, MINUTE);
	await expectSeen(changed(page));
	await expect(rows(page)).toHaveText([/CVE-1 .* 3 Machines$/, /CVE-2 .* 4 Machines$/]);
	expect(await top()).toBe(before);
	await update(page).click();
	await expect(rows(page)).toHaveText([/CVE-3/, /CVE-2/, /CVE-1/]);
	await expect(title(page)).toBeFocused();
	await expect(changed(page)).toHaveCount(0);

	// A later failure changes nothing.
	server.allFindings.answer = answers.databaseDown;
	await letTimePass(page, MINUTE);
	await expect(rows(page)).toHaveCount(3);
	await expect(list(page).getByRole('alert')).toHaveCount(0);
});

test('the list by Machine keeps its order too', async ({ page, server }) => {
	plant(server, known('CVE-1', { on: names.slice(0, 2) }), known('CVE-2'));
	await openWithClock(page, '/findings?by=machine');
	await expect(rows(page)).toHaveText([/^web-01 .* 2 Findings$/, /^web-02 .* 1 Finding$/]);
	server.allFindings.findings.push(known('CVE-3', { on: ['web-01'] }));
	await letTimePass(page, MINUTE);
	await expect(rows(page)).toHaveText([/^web-01 .* 3 Findings$/, /^web-02 .* 1 Finding$/]);
	await expect(changed(page)).toHaveCount(0);
	server.allFindings.findings.push(...many(4, { on: ['web-02'] }));
	await letTimePass(page, MINUTE);
	await expectSeen(changed(page));
	await expect(rows(page)).toHaveText([/^web-01 .* 3 Findings$/, /^web-02 .* 5 Findings$/]);
	await update(page).click();
	await expect(rows(page)).toHaveText([/^web-02 /, /^web-01 /]);
});

test('a first answer that fails has "Try again"', async ({ page, server }) => {
	plant(server, known('CVE-1'));
	server.allFindings.answer = answers.databaseDown;
	await openWithClock(page);
	const alert = list(page).getByRole('alert');
	await expect(alert).toHaveText('Infra cannot show the Findings.');
	await expectSeen(list(page).getByText('What to fix first, and where.'));
	const again = list(page).getByRole('button', { name: 'Try again' });
	const old = await alert.elementHandle();
	await again.click();
	// A screen reader says the same words again only when they are a new element.
	await expect.poll(() => old?.evaluate((one) => one.isConnected)).toBe(false);
	server.allFindings.answer = undefined;
	await again.click();
	await expect(rows(page)).toHaveCount(1);
	await expect(title(page)).toBeFocused();
});

test('an answer to an older question changes nothing', async ({ page, server }) => {
	plant(server, known('CVE-1'), known('CVE-2', { severity: 'low' }));
	await page.goto('/findings');
	await expect(rows(page)).toHaveCount(2);
	const late = hold(answers.databaseDown);
	server.allFindings.answer = late.answer;
	const severity = list(page).getByLabel('Severity', { exact: true });
	await severity.selectOption('High');
	await expect.poll(() => server.allFindings.asked).toContain('by-vulnerability?severity=high');
	server.allFindings.answer = undefined;
	await severity.selectOption('Low');
	await expect(rows(page)).toHaveText([/CVE-2/]);
	late.release();
	await page.evaluate(() => new Promise(requestAnimationFrame));
	await expect(rows(page)).toHaveText([/CVE-2/]);
	await expect(list(page).getByRole('alert')).toHaveCount(0);
});
