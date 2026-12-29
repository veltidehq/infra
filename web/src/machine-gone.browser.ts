// Browser tests: another person revokes or removes a Machine while its row, its page or a confirmation is open.
import type { Page } from '@playwright/test';
import {
	type Server,
	administrator,
	answers,
	expect,
	expectSeen,
	hold,
	test
} from './built-interface';
import { NOW } from './join-proofs';
import { letTimePass, machine, report, reportedAgo, revoked, stopAsking } from './machines';

const REVOKED = 'This Agent was revoked on 10 March 2026. Infra accepts nothing from it.';
const list = (page: Page) => page.locator('section#list');
const detail = (page: Page) => page.locator('main');
const rows = (page: Page) => list(page).getByRole('listitem');
const line = (page: Page, sentence: string) =>
	list(page).getByRole('status').filter({ hasText: sentence });
const update = (page: Page) => list(page).getByRole('button', { name: 'Update the list' });
const notFound = (page: Page) =>
	page.getByRole('heading', { level: 1, name: 'Infra did not find this.' });

const places = (page: Page) =>
	rows(page).evaluateAll((all) => all.map((one) => one.getBoundingClientRect().top));

function plant(server: Server) {
	const all = ['web-01', 'web-02', 'web-03'].map((name) => reportedAgo(machine(name), 1));
	server.machines.all = all;
	for (const { id } of all) server.machines.reports.set(id, report());
	return all.map(({ id }) => id) as [string, string, string];
}

/** With a stopped clock, only `letTimePass` lets the page ask. A menu needs the clock. */
async function open(page: Page, address: string, isStopped = true) {
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	if (isStopped) await page.clock.pauseAt(start + 1000);
	await page.goto(address);
}

async function choose(page: Page, choice: 'Revoke the Agent' | 'Remove the Machine') {
	await detail(page).getByRole('button', { name: /^More/ }).click();
	await page.getByRole('menuitem', { name: choice }).click();
	await expect(detail(page).getByRole('button', { name: 'Confirm' })).toBeVisible();
}

for (const width of [1440, 1023, 320]) {
	test(`a removed Machine keeps its row until Update the list, in a window of ${width}px`, async ({
		page,
		server
	}) => {
		await page.setViewportSize({ width, height: 900 });
		const [first, second] = plant(server);
		await open(page, '/machines');
		await expect(rows(page)).toHaveCount(3);
		const before = await places(page);
		server.machines.remove(second);
		await letTimePass(page);
		await expect(rows(page).nth(1)).toHaveText(/^\s*web-02\s*Removed\s*$/);
		await expectSeen(line(page, '1 Machine was removed'));
		expect(await places(page)).toEqual(before);
		server.machines.remove(first);
		await letTimePass(page);
		await expectSeen(line(page, '2 Machines were removed'));
		server.machines.all.push(machine('web-04'));
		await letTimePass(page);
		await expectSeen(line(page, '3 changes in the list'));
		await expect(rows(page)).toHaveCount(3);
		expect(await places(page)).toEqual(before);

		await update(page).click();
		await expect(rows(page)).toHaveCount(2);
		await expect(rows(page)).toContainText(['web-03', 'web-04']);
		await expect(update(page)).toHaveCount(0);
	});
}

test('the date is the one of the revocation, and not of the last report', async ({
	page,
	server
}) => {
	const [first] = plant(server);
	const [one, ...others] = server.machines.all;
	server.machines.all = [revoked(one!, '2026-03-12T09:12:00.123456Z'), ...others];
	await open(page, `/machines/${first}`);
	const line = detail(page).getByText(REVOKED.replace('10 March', '12 March'), { exact: true });
	await expectSeen(line);
	await expect(rows(page).first()).toHaveText(/^\s*web-01\s*Agent revoked on 12 March 2026\s*$/);
});

test('a Machine that never reported has the date of its revocation too', async ({
	page,
	server
}) => {
	server.machines.all = [revoked(machine('web-01'))];
	await open(page, '/machines');
	await expect(rows(page)).toHaveText([/^\s*web-01\s*Agent revoked on 10 March 2026\s*$/]);
});

test.describe('in a time zone that is behind UTC', () => {
	test.use({ timezoneId: 'America/New_York' });

	test('the page and the row have the same day of the revocation', async ({ page, server }) => {
		const [first] = plant(server);
		server.machines.revoke(first);
		await open(page, `/machines/${first}`);
		await expectSeen(detail(page).getByText(REVOKED, { exact: true }));
		await expect(rows(page).first()).toContainText('Agent revoked on 10 March 2026');
	});
});

test('an old sign-in is sufficient to revoke and to remove', async ({ page, server }) => {
	server.session = { ...administrator, is_recent: false };
	const [first] = plant(server);
	await open(page, `/machines/${first}`, false);
	await choose(page, 'Revoke the Agent');
	await detail(page).getByRole('button', { name: 'Confirm' }).click();
	await expect(detail(page).getByText(REVOKED, { exact: true })).toBeFocused();
	await choose(page, 'Remove the Machine');
	await detail(page).getByRole('button', { name: 'Confirm' }).click();
	await expect(rows(page)).toHaveCount(2);
});

test('an own removal leaves the row of another Machine with the same name', async ({
	page,
	server
}) => {
	const [first] = plant(server);
	server.machines.all.push(machine('web-01'));
	await open(page, `/machines/${first}`, false);
	await choose(page, 'Remove the Machine');
	await detail(page).getByRole('button', { name: 'Confirm' }).click();
	await expect(rows(page)).toHaveCount(3);
	await expect(rows(page)).toContainText(['web-02', 'web-03', 'web-01']);
});

test('a confirmation does not go on to the next Machine that the person opens', async ({
	page,
	server
}) => {
	const [first] = plant(server);
	await open(page, `/machines/${first}`, false);
	await choose(page, 'Remove the Machine');
	await rows(page).nth(1).getByRole('link').click();
	await expectSeen(detail(page).getByRole('heading', { level: 2, name: 'web-02' }));
	await expectSeen(detail(page).getByRole('button', { name: /^More\b.*web-02/ }));
	await expect(detail(page).getByRole('button', { name: 'Confirm' })).toHaveCount(0);
});

test('a slow list after an own revocation takes no focus on the page that the person opened since', async ({
	page,
	server
}) => {
	const [first] = plant(server);
	await open(page, `/machines/${first}`, false);
	await choose(page, 'Revoke the Agent');
	// Then only the question after Confirm is on its way.
	await stopAsking(page);
	const slow = hold(server.machines.list);
	server.machines.answer = slow.answer;
	const { asked } = server.machines;
	await detail(page).getByRole('button', { name: 'Confirm' }).click();
	await expect.poll(() => server.machines.asked).toBe(asked + 1);
	expect(server.machines.revocations).toEqual([first]);
	// Until the new list is there, nothing looks as before the revocation.
	await expect(detail(page).getByRole('button', { name: 'Confirm' })).toHaveCount(0);
	await page.keyboard.press('Escape');
	await expect(detail(page).getByRole('button', { name: /^More/ })).toHaveCount(0);
	await page.clock.resume();
	await rows(page).nth(1).getByRole('link').click();
	await expectSeen(detail(page).getByRole('heading', { level: 2, name: 'web-02' }));
	const search = list(page).getByRole('searchbox');
	await search.focus();
	// The page asks again only after the slow question ended.
	expect(server.machines.asked).toBe(asked + 1);
	slow.release();
	await expect(rows(page).first()).toContainText('Agent revoked on');
	await page.evaluate(() => new Promise(requestAnimationFrame));
	await expect(search).toBeFocused();
});

test('an own removal moves no other row, also when another Machine changed its group', async ({
	page,
	server
}) => {
	const [first, , third] = plant(server);
	await open(page, `/machines/${first}`, false);
	await choose(page, 'Remove the Machine');
	server.machines.revoke(third);
	await letTimePass(page);
	await expect(rows(page).last()).toContainText('Agent revoked on');
	await detail(page).getByRole('button', { name: 'Confirm' }).click();
	await expect(rows(page)).toHaveCount(2);
	await expectSeen(line(page, '1 Machine changed group'));
	await expect(list(page).getByRole('heading', { level: 2 })).toHaveText(['Reporting 2']);
});

test('a revoked Machine that another person removes has the word Removed in its row', async ({
	page,
	server
}) => {
	const [first] = plant(server);
	server.machines.revoke(first);
	await open(page, '/machines');
	await expect(rows(page).first()).toContainText('Agent revoked on');
	server.machines.remove(first);
	await letTimePass(page);
	await expect(rows(page).first()).toHaveText(/^\s*web-01\s*Removed\s*$/);
});

test('a row with the word Removed opens a page that says so and has the focus', async ({
	page,
	server
}) => {
	const [first] = plant(server);
	await open(page, '/machines');
	await expect(rows(page)).toHaveCount(3);
	server.machines.remove(first);
	await letTimePass(page);
	await expect(rows(page).first()).toContainText('Removed');
	await page.clock.resume();
	await rows(page).first().getByRole('link').click();
	await expectSeen(notFound(page));
	await expect(notFound(page)).toBeFocused();
});

test('a page that is open says that the Machine is gone, without a reload', async ({
	page,
	server
}) => {
	const [first] = plant(server);
	await open(page, `/machines/${first}`);
	await expect(detail(page).locator('dl')).toBeVisible();
	server.machines.remove(first);
	await letTimePass(page);
	await expectSeen(notFound(page));
	await expect(notFound(page)).toBeFocused();
	await expect(page).toHaveTitle('Machine not found - Infra');
	// Only this Machine is gone. The page needs its clock to go on to another address.
	await page.clock.resume();
	const navigation = page.getByRole('navigation', { name: 'Main' });
	await navigation.getByRole('link', { name: /^Machines/ }).click();
	await rows(page).nth(1).getByRole('link').click();
	await expect(detail(page).locator('dl')).toBeVisible();
	await expect(notFound(page)).toHaveCount(0);
});

test('a Machine that is gone takes no focus from a person who is in the sidebar', async ({
	page,
	server
}) => {
	const [first] = plant(server);
	await open(page, `/machines/${first}`);
	await expect(detail(page).locator('dl')).toBeVisible();
	const history = page
		.getByRole('navigation', { name: 'Main' })
		.getByRole('link', { name: 'History' });
	await history.focus();
	server.machines.remove(first);
	await letTimePass(page);
	await expectSeen(notFound(page));
	await expect(history).toBeFocused();
});

test('a page without facts says that the Machine is gone, and has the focus too', async ({
	page,
	server
}) => {
	const [first] = plant(server);
	server.machines.inventoryAnswer = answers.databaseDown;
	await open(page, `/machines/${first}`);
	await expectSeen(detail(page).getByText('Infra cannot show this Machine.'));
	server.machines.inventoryAnswer = undefined;
	server.machines.remove(first);
	await letTimePass(page);
	await expectSeen(notFound(page));
	await expect(notFound(page)).toBeFocused();
});

test('after an own removal, the next page still says that its Machine is gone', async ({
	page,
	server
}) => {
	const [first, second] = plant(server);
	await open(page, `/machines/${first}`, false);
	await choose(page, 'Remove the Machine');
	await detail(page).getByRole('button', { name: 'Confirm' }).click();
	await expect(rows(page)).toHaveCount(2);
	await rows(page).first().getByRole('link').click();
	await expect(detail(page).locator('dl')).toBeVisible();
	server.machines.remove(second);
	await letTimePass(page);
	await expectSeen(notFound(page));
});

test('Confirm for a Machine that is gone gives the same page', async ({ page, server }) => {
	const [first] = plant(server);
	await open(page, `/machines/${first}`, false);
	await choose(page, 'Revoke the Agent');
	// Else the next question for the list finds it out.
	await stopAsking(page);
	server.machines.remove(first);
	await detail(page).getByRole('button', { name: 'Confirm' }).click();
	await expectSeen(notFound(page));
	await expect(notFound(page)).toBeFocused();
});

test('a revocation by another person closes the confirmation of the same', async ({
	page,
	server
}) => {
	const [first] = plant(server);
	await open(page, `/machines/${first}`, false);
	await choose(page, 'Revoke the Agent');
	server.machines.revoke(first);
	await letTimePass(page);
	await expect(detail(page).getByRole('button', { name: 'Confirm' })).toHaveCount(0);
	await expect(detail(page).getByText(REVOKED, { exact: true })).toBeFocused();
	expect(server.machines.revocations).toEqual([]);
});
