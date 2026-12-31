// Browser tests: the page Machines says that Infra has no Vulnerability Data, and never looks as if all is good.
import type { Page } from '@playwright/test';
import { type Server, administrator, answers, expect, expectSeen, test } from './built-interface';
import { assessment } from './findings';
import { NOW } from './join-proofs';
import { letTimePass, machine, report, reportedAgo } from './machines';
import { DAY, activeSince } from './vulnerability-data';

const MISSING = 'No Vulnerability Data yet. Nothing is assessed.';
const ARRIVED = 'Infra has Vulnerability Data now.';
const ASK = 'Ask an Administrator.';

const list = (page: Page) => page.locator('section#list');
const rows = (page: Page) => list(page).getByRole('listitem');
const missing = (page: Page) => list(page).getByText(MISSING, { exact: true });
const link = (page: Page) => list(page).getByRole('link', { name: 'Open its settings' });
/** The line, and not the words for a screen reader. */
const arrived = (page: Page) => list(page).locator('p:not([role=status])', { hasText: ARRIVED });
const top = async (page: Page) => (await rows(page).first().boundingBox())?.y ?? NaN;

async function open(page: Page, server: Server, hasMachines = true) {
	if (hasMachines) server.machines.all = [reportedAgo(machine('web-01'), 1), machine('web-02')];
	// The real server gives no other answer without data.
	const noData = assessment({ state: 'no_data', finding_count: null });
	for (const { id } of server.machines.all.slice(0, 1)) server.machines.assessments.set(id, noData);
	await page.clock.install({ time: Date.parse(NOW) });
	await page.goto('/machines');
}

for (const width of [1440, 1023, 320]) {
	test(`without data, the line leads to its settings, in a window of ${width}px`, async ({
		page,
		server
	}) => {
		await page.setViewportSize({ width, height: 900 });
		server.data.forget();
		await open(page, server);
		await expect(rows(page)).toHaveCount(2);
		await expectSeen(missing(page));
		// No zeros and no all-clear. Only the filter has the word for a good state.
		const good = list(page).getByText(/\b0\b|no vulnerabilities|up to date|all good/i);
		await expect(good.and(page.locator(':not(option)'))).toHaveCount(0);
		await expect(rows(page).first()).toContainText('No vulnerability data. Last report 1 h ago');
		await link(page).click();
		await expect(page).toHaveURL('/settings/vulnerability-data');
		await expectSeen(page.locator('main').getByText('The first check runs now.'));
	});
}

test('an empty list has the line too', async ({ page, server }) => {
	server.data.forget();
	await open(page, server, false);
	await expectSeen(missing(page));
	await expectSeen(list(page).getByText('No Machines yet.'));
});

test('a person who can only view reads whom to ask', async ({ page, server }) => {
	server.data.forget();
	server.session = { ...administrator, roles: ['viewer'] as never };
	await open(page, server);
	await expectSeen(missing(page));
	await expectSeen(list(page).getByText(ASK, { exact: true }));
	await expect(link(page)).toHaveCount(0);
});

test('with data there is no line, also with old data, and the page asks one time', async ({
	page,
	server
}) => {
	server.data.state.active = activeSince(30 * DAY);
	await open(page, server);
	await expect(rows(page)).toHaveCount(2);
	await expect.poll(() => server.data.asked).toBe(1);
	await letTimePass(page);
	await expect(missing(page).or(arrived(page)).or(link(page))).toHaveCount(0);
	expect(server.data.asked).toBe(1);
});

for (const width of [1440, 320]) {
	test(`data that arrives changes the line, and no row moves, in a window of ${width}px`, async ({
		page,
		server
	}) => {
		await page.setViewportSize({ width, height: 900 });
		server.data.forget();
		await open(page, server);
		await expectSeen(missing(page));
		await expect(rows(page)).toHaveCount(2);
		const spoken = list(page).getByRole('status').filter({ hasText: ARRIVED });
		await expect(spoken).toHaveCount(0);
		// A screen reader follows only a region that was there before its text.
		await list(page)
			.getByRole('status')
			.evaluateAll((all) => all.forEach((one) => one.setAttribute('data-was-there', '')));
		await link(page).focus();
		const before = await top(page);
		server.data.state.active = activeSince(DAY);
		await letTimePass(page);
		await expectSeen(arrived(page));
		await expect(missing(page)).toBeHidden();
		await expect(link(page)).toHaveCount(0);
		expect(await top(page)).toBe(before);
		await expect(spoken).toHaveAttribute('data-was-there', '');
		// The link had the focus, and it is not there any more.
		await expect(page.getByRole('heading', { level: 1, name: 'Machines' })).toBeFocused();
		const { asked } = server.data;
		await letTimePass(page);
		expect(server.data.asked).toBe(asked);
		// The line belongs to this visit.
		await page.reload();
		await expect(rows(page)).toHaveCount(2);
		await expect(missing(page).or(arrived(page))).toHaveCount(0);
	});
}

test('a question that fails says nothing, and the next one can say it', async ({
	page,
	server
}) => {
	server.data.forget();
	for (const answer of [answers.databaseDown, answers.networkError, answers.proxyPage]) {
		server.data.answer = answer;
		if (page.url() === 'about:blank') await open(page, server);
		else await page.reload();
		await expect(rows(page)).toHaveCount(2);
		const { asked } = server.data;
		await letTimePass(page);
		expect(server.data.asked).toBeGreaterThan(asked);
		await expect(missing(page).or(arrived(page))).toHaveCount(0);
		await expect(list(page).getByRole('alert')).toHaveCount(0);
	}
	server.data.answer = undefined;
	await letTimePass(page);
	await expectSeen(missing(page));
	// A line that is there stays when a later question fails.
	server.data.answer = answers.databaseDown;
	await letTimePass(page);
	await expectSeen(missing(page));
});

test('the line stays while a Machine is open', async ({ page, server }) => {
	server.data.forget();
	await open(page, server);
	server.machines.reports.set(server.machines.all[0]!.id, report());
	await expectSeen(missing(page));
	await rows(page).first().click();
	await expect(page.locator('main dl')).toBeVisible();
	await expectSeen(missing(page));
});
