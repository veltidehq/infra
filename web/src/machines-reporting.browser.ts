// Browser tests: Machines that do not report: their group, their words, their page, and what changes in an open list.
import type { Page } from '@playwright/test';
import { type Server, answers, expect, expectSeen, test } from './built-interface';
import { assessment } from './findings';
import { NOW } from './join-proofs';
import { letTimePass, machine, report, reportedAgo } from './machines';

const list = (page: Page) => page.locator('section#list');
const detail = (page: Page) => page.locator('main');
const rows = (page: Page) => list(page).getByRole('listitem');
const groups = (page: Page) => list(page).getByRole('heading', { level: 2 });
const line = (page: Page, sentence: string) =>
	list(page).getByRole('status').filter({ hasText: sentence });
const update = (page: Page) => list(page).getByRole('button', { name: 'Update the list' });
const icon = 'svg[aria-hidden=true]';

const places = (page: Page) =>
	rows(page).evaluateAll((all) => all.map((one) => one.getBoundingClientRect().top));

/** From then on, only `letTimePass` lets the page ask. */
async function open(page: Page, address = '/machines') {
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	await page.clock.pauseAt(start + 1000);
	await page.goto(address);
	await expect(rows(page).first()).toBeVisible();
}

/** The Machine at this place gets a last report so many hours ago. */
function setLastReport(server: Server, place: number, hours: number) {
	server.machines.all = server.machines.all.map((one, index) =>
		index === place ? reportedAgo(one, hours) : one
	);
}

test('To check comes first, with an icon, words and the last report', async ({ page, server }) => {
	server.machines.all = [
		reportedAgo(machine('web-01'), 2.98),
		reportedAgo(machine('web-02'), 3),
		machine('new'),
		{ ...machine('never'), is_reporting: false },
		reportedAgo(machine('web-03'), 72)
	];
	await open(page);
	await expect(groups(page)).toHaveText(['To check 3', 'Up to date 1', 'Not assessed 1']);
	const said = [
		['web-02', 'Not reporting. Last report 3 h ago', 1],
		['never', 'Not reporting. No report since it joined', 1],
		['web-03', 'Not reporting. Last report 3 days ago', 1],
		['web-01', 'Last report 2 h ago', 0],
		['new', 'Joined on 9 March 2026, 14:30', 0]
	] as const;
	await expect(rows(page)).toHaveCount(said.length);
	for (const [place, [name, words, icons]] of said.entries()) {
		const row = rows(page).nth(place);
		await expect(row).toHaveText(new RegExp(`^\\s*${name}\\s*${words}\\s*$`));
		await expect(row.locator(icon)).toHaveCount(icons);
	}
});

test('a release without security updates says so in the list, and a silent Machine only that', async ({
	page,
	server
}) => {
	const [ended, silent] = [reportedAgo(machine('old'), 1), reportedAgo(machine('older'), 5)];
	server.machines.all = [ended, silent];
	for (const { id } of [ended, silent])
		server.machines.assessments.set(id, assessment({ is_release_ended: true }));
	await open(page);
	await expect(rows(page).filter({ hasText: 'older' })).toContainText(
		'Not reporting. Last report 5 h'
	);
	const row = rows(page).filter({ hasText: 'Release ended. Last report 1 h ago' });
	await expect(row).toHaveCount(1);
	await expect(row.locator(icon)).toHaveCount(1);
});

test('without a Machine to check there is only one group', async ({ page, server }) => {
	server.machines.all = [machine('web-01')];
	await open(page);
	await expect(groups(page)).toHaveText(['Not assessed 1']);
	await expect(rows(page).locator(icon)).toHaveCount(0);
});

for (const width of [1440, 1023, 320]) {
	test(`a row that changes its group stays in its place until Update the list, in a window of ${width}px`, async ({
		page,
		server
	}) => {
		await page.setViewportSize({ width, height: 900 });
		server.machines.all = ['web-01', 'web-02', 'web-03'].map((name) =>
			reportedAgo(machine(name), 1)
		);
		await open(page);
		const before = await places(page);
		// A new report changes only a text.
		setLastReport(server, 0, 0.5);
		await letTimePass(page);
		await expect(rows(page).first()).toContainText('Last report 30 min ago');
		await expect(update(page)).toHaveCount(0);

		setLastReport(server, 1, 3);
		await letTimePass(page);
		await expect(rows(page).nth(1)).toContainText('Not reporting. Last report 3 h ago');
		await expectSeen(line(page, '1 Machine changed'));
		await expect(groups(page)).toHaveText(['Up to date 3']);
		expect(await places(page)).toEqual(before);

		setLastReport(server, 2, 4);
		await letTimePass(page);
		await expectSeen(line(page, '2 Machines changed'));
		server.machines.all.push(machine('web-04'));
		await letTimePass(page);
		await expectSeen(line(page, '3 changes in the list'));
		expect(await places(page)).toEqual(before);

		await update(page).click();
		await expect(groups(page)).toHaveText(['To check 2', 'Up to date 1', 'Not assessed 1']);
		await expect(rows(page)).toContainText(['web-02', 'web-03', 'web-01', 'web-04']);
		await expect(update(page)).toHaveCount(0);
		await expect(page.getByRole('heading', { level: 1, name: 'Machines' })).toBeFocused();

		// Back in its first group, the Machine has nothing to update.
		setLastReport(server, 1, 0);
		await letTimePass(page);
		await expectSeen(line(page, '1 Machine changed'));
		setLastReport(server, 1, 3);
		await letTimePass(page);
		await expect(update(page)).toHaveCount(0);
	});
}

test('a change that the filter hides gives no line', async ({ page, server }) => {
	server.machines.all = [machine('web-01'), machine('db-01')];
	await open(page, '/machines?q=web');
	setLastReport(server, 1, 3);
	server.machines.all.push(machine('db-02'));
	await letTimePass(page);
	await expect(page.getByRole('navigation').getByRole('link', { name: /1 needs/ })).toBeVisible();
	await expect(update(page)).toHaveCount(0);
	server.machines.all.push(machine('web-02'));
	await letTimePass(page);
	await expectSeen(line(page, '1 new Machine joined'));
});

test('the page of a Machine says that its facts are old, until the new ones are there', async ({
	page,
	server
}) => {
	const one = reportedAgo(machine('web-01'), 5);
	server.machines.all = [one];
	server.machines.reports.set(one.id, report());
	await open(page, `/machines/${one.id}`);
	const stale = detail(page).getByText('Last report 5 h ago. What you see is from then.');
	await expectSeen(stale);
	await expect(detail(page).locator(`p ${icon}`)).toHaveCount(1);
	const facts = await detail(page).locator('dl').boundingBox();
	expect((await stale.boundingBox())?.y).toBeLessThan(facts?.y ?? 0);
	const joined = detail(page)
		.locator('dt', { hasText: 'Joined' })
		.locator('xpath=following::dd[1]');
	await expect(joined).toHaveText('9 March 2026, 14:30');

	// The list knows the new report first. Without its facts, the old ones keep their line.
	const kernel = detail(page).getByText('7.0.0-1-generic');
	server.machines.all = [reportedAgo(one, 0)];
	const reported_at = '2026-03-10T09:12:01.123456Z';
	server.machines.reports.set(one.id, report({ reported_at, running_kernel: '7.0.0-1-generic' }));
	server.machines.inventoryAnswer = answers.databaseDown;
	await letTimePass(page);
	await expect(rows(page).first()).toContainText('Last report less than 1 min ago');
	await expectSeen(stale);
	await expect(kernel).toHaveCount(0);
	server.machines.inventoryAnswer = undefined;
	await letTimePass(page);
	await expectSeen(kernel);
	await expect(detail(page).getByText('What you see is from then.')).toHaveCount(0);
});

test('new facts have no line, also when the list does not know them yet', async ({
	page,
	server
}) => {
	const one = reportedAgo(machine('web-01'), 5);
	server.machines.all = [one];
	server.machines.reports.set(one.id, report());
	await open(page, `/machines/${one.id}`);
	const stale = detail(page).getByText('What you see is from then.');
	await expectSeen(stale);
	// From now on, only the page of the Machine gets an answer.
	server.machines.answer = answers.databaseDown;
	const reported_at = '2026-03-10T09:12:01.123456Z';
	server.machines.reports.set(one.id, report({ reported_at, running_kernel: '7.0.0-1-generic' }));
	await letTimePass(page, 66_000);
	await expectSeen(detail(page).getByText('7.0.0-1-generic'));
	await expect(stale).toHaveCount(0);
});

test('a Machine that never reported says so on its page', async ({ page, server }) => {
	const one = { ...machine('web-01'), is_reporting: false };
	server.machines.all = [one];
	await open(page, `/machines/${one.id}`);
	await expectSeen(
		detail(page).getByText('Not reporting. This Machine never sent a report.', { exact: true })
	);
	await expect(detail(page).getByText(/^There is no report yet/)).toHaveCount(0);
	// The row has no room for it any more.
	await expectSeen(detail(page).getByText('It joined on 9 March 2026, 14:30.', { exact: true }));
});

test('a report from before the upgrade gives its own time to the page', async ({
	page,
	server
}) => {
	const one = { ...machine('web-01'), is_reporting: false };
	server.machines.all = [one];
	server.machines.reports.set(one.id, report());
	// The list has no time for it.
	server.machines.answer = (route) => route.fulfill({ json: { machines: [one] } });
	await open(page, `/machines/${one.id}`);
	const stale = 'Last report 10 March 2026, 09:10. What you see is from then.';
	await expectSeen(detail(page).getByText(stale, { exact: true }));
	await expect(detail(page).getByText(/never sent a report/)).toHaveCount(0);
});
