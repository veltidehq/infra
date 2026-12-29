// Browser tests: Revoke and Remove on the page of a Machine, from the menu through the confirmation in place to the result.
import type { Locator, Page } from '@playwright/test';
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
import { NOW } from './join-proofs';
import { type Machine, letTimePass, machine, report, reportedAgo, stopAsking } from './machines';

const REVOKE = 'Revoke the Agent';
const REMOVE = 'Remove the Machine';
const REVOKE_SENTENCE =
	'This ends the access of this Agent at once and for good, and the Machine must join again before it can report.';
const REMOVE_SENTENCE =
	'This revokes the Agent of web-01 and takes the Machine out of all lists for good, but its History stays.';
const REVOKED = 'This Agent was revoked on 10 March 2026. Infra accepts nothing from it.';

const list = (page: Page) => page.locator('section#list');
const detail = (page: Page) => page.locator('main');
const rows = (page: Page) => list(page).getByRole('listitem');
const title = (page: Page) => detail(page).getByRole('heading', { level: 2, name: 'web-01' });
const pageTitle = (page: Page) => page.getByRole('heading', { level: 1, name: 'Machines' });
/** Its name has the Machine too, for a person who hears only the button. */
const more = (page: Page) => detail(page).getByRole('button', { name: /^More\b.*web-01/ });
const item = (page: Page, name: string) => page.getByRole('menuitem', { name, exact: true });
const says = (page: Page, sentence: string) => detail(page).getByText(sentence, { exact: true });
const cancel = (page: Page) => detail(page).getByRole('button', { name: 'Cancel' });
const confirm = (page: Page) => detail(page).getByRole('button', { name: 'Confirm' });
const tryAgain = (page: Page) => detail(page).getByRole('button', { name: 'Try again' });
const alert = (page: Page) => page.getByRole('alert');
/** What a screen reader says without a move of the focus. */
const polite = (page: Page, words: string | RegExp) =>
	page.getByRole('status').filter({ hasText: words });

/** The page asks for the list each 4 s, so on a busy computer this needs more than the usual 5 s. */
const expectAsked = (server: Server, times: number) =>
	expect.poll(() => server.machines.asked, { timeout: 10_000 }).toBe(times);

const ends = [
	{
		name: 'Revoke',
		choice: REVOKE,
		sentence: REVOKE_SENTENCE,
		sent: (server: Server) => server.machines.revocations
	},
	{
		name: 'Remove',
		choice: REMOVE,
		sentence: REMOVE_SENTENCE,
		sent: (server: Server) => server.machines.removals
	}
];

/** Opens the page of web-01, which reported an hour ago and joined before web-02. */
async function open(page: Page, server: Server, query = ''): Promise<Machine> {
	// The clock goes on, because the menu needs its timers.
	await page.clock.install({ time: Date.parse(NOW) });
	const one = reportedAgo(machine('web-01'), 1);
	server.machines.all = [one, machine('web-02'), machine('db-01')];
	server.machines.reports.set(one.id, report());
	await page.goto(`/machines/${one.id}${query}`);
	await expectSeen(more(page));
	return one;
}

async function choose(page: Page, choice: string) {
	await more(page).click();
	await item(page, choice).click();
	await expect(cancel(page)).toBeVisible();
}

for (const { name, choice, sentence, sent } of ends) {
	test(`${name} puts one sentence in the place of the button, then Cancel, then Confirm`, async ({
		page,
		server
	}) => {
		const one = await open(page, server);
		await more(page).focus();
		await page.keyboard.press('Enter');
		await expect(page.getByRole('menuitem')).toHaveText([REVOKE, REMOVE]);
		await item(page, choice).focus();
		await page.keyboard.press('Enter');
		await expect(says(page, sentence)).toBeFocused();
		await expectSeen(says(page, sentence));
		await expect(more(page).or(page.getByRole('menu'))).toHaveCount(0);
		await page.keyboard.press('Tab');
		await expect(cancel(page)).toBeFocused();
		await page.keyboard.press('Tab');
		await expect(confirm(page)).toBeFocused();
		await expectSeen(confirm(page));
		expect(await countLimeButtons(page)).toBe(0);
		// Confirm has no colour of its own, so it is not red either.
		const look = (button: Locator) =>
			button.evaluate((one) => [
				getComputedStyle(one).backgroundColor,
				getComputedStyle(one).color
			]);
		expect(await look(confirm(page))).toEqual(await look(cancel(page)));
		await expect(page.getByRole('dialog').or(page.getByRole('alertdialog'))).toHaveCount(0);
		// The person still sees which Machine this is, and what Infra knows about it.
		await expectSeen(title(page));
		await expect(detail(page).locator('dl')).toBeVisible();
		expect(sent(server)).toEqual([]);

		await page.keyboard.press('Enter');
		await expect(says(page, sentence)).toHaveCount(0);
		const { revocations, removals } = server.machines;
		expect([...revocations, ...removals]).toEqual([one.id]);
		expect(sent(server)).toEqual([one.id]);
	});

	test(`Escape and Cancel put the focus back on the button, and ${name} is not sent`, async ({
		page,
		server
	}) => {
		await open(page, server);
		const close = [
			() => page.keyboard.press('Escape'),
			() => cancel(page).click(),
			async () => {
				await confirm(page).focus();
				await page.keyboard.press('Escape');
			}
		];
		for (const closeIt of close) {
			await choose(page, choice);
			await expect(says(page, sentence)).toBeFocused();
			await closeIt();
			await expect(says(page, sentence)).toHaveCount(0);
			await expect(more(page)).toBeFocused();
		}
		// A request that the page sent would be at the Server before the new list.
		await page.reload();
		await expect(rows(page)).toHaveCount(3);
		expect([...server.machines.revocations, ...server.machines.removals]).toEqual([]);
	});

	for (const { cause, answer } of [
		{ cause: 'a database that is away', answer: answers.databaseDown },
		{ cause: 'no answer', answer: answers.networkError },
		{ cause: 'an empty answer of a proxy', answer: answers.emptyBadGateway }
	]) {
		test(`${name} without a useful answer (${cause}) gives an alert with Try again`, async ({
			page,
			server
		}) => {
			const one = await open(page, server);
			server.machines.revokeAnswer = server.machines.removeAnswer = answer;
			await choose(page, choice);
			await confirm(page).click();
			await expect(alert(page)).toHaveCount(1);
			await expectSeen(alert(page));
			// The page has its own sentence. The one of the server is not for a person.
			await expect(alert(page)).toHaveText(/[a-z][.!?]\s*$/);
			await expect(page.getByText('message-of-the-server')).toHaveCount(0);
			await expectSeen(tryAgain(page));
			await expect(confirm(page)).toHaveCount(0);
			expect(await countLimeButtons(page)).toBe(0);
			// Nothing says that it worked.
			await expect(polite(page, /revoked|removed/)).toHaveCount(0);
			await expect(says(page, REVOKED)).toHaveCount(0);
			await expect(rows(page).first()).toContainText('Last report 1 h ago');

			// The Server possibly did it, so Cancel asks for the list. With the clock stopped, nothing else asks.
			await stopAsking(page);
			const { asked } = server.machines;
			await cancel(page).click();
			await expect.poll(() => server.machines.asked).toBe(asked + 1);
			await expect(more(page)).toBeFocused();
			await expect(alert(page)).toHaveCount(0);
			await page.clock.resume();

			await choose(page, choice);
			await confirm(page).click();
			await expectSeen(tryAgain(page));
			server.machines.revokeAnswer = server.machines.removeAnswer = undefined;
			await tryAgain(page).click();
			await expect(says(page, sentence).or(alert(page))).toHaveCount(0);
			expect(sent(server)).toEqual([one.id, one.id, one.id]);
		});
	}
}

test('Confirm ignores a key press that began in the menu', async ({ page, server }) => {
	const one = await open(page, server);
	await more(page).click();
	await item(page, REMOVE).focus();
	await page.keyboard.down('Enter');
	await expect(says(page, REMOVE_SENTENCE)).toBeFocused();
	// The person still holds the key and reaches Confirm, and the keyboard repeats the press.
	await confirm(page).focus();
	await page.keyboard.down('Enter');
	await page.keyboard.up('Enter');
	await expect(confirm(page)).toBeFocused();
	await expectSeen(says(page, REMOVE_SENTENCE));
	expect(server.machines.removals).toEqual([]);
	// A press that begins on Confirm removes the Machine.
	await page.keyboard.press('Enter');
	await expect(page).toHaveURL('/machines');
	expect(server.machines.removals).toEqual([one.id]);
});

test('an Enter that a person holds on Cancel does not open the menu again', async ({
	page,
	server
}) => {
	await open(page, server);
	await choose(page, REMOVE);
	await cancel(page).focus();
	await page.keyboard.down('Enter');
	await expect(more(page)).toBeFocused();
	// The person still holds the key, and the keyboard repeats the press on the button that has the focus now.
	await page.keyboard.down('Enter');
	await page.keyboard.up('Enter');
	// A menu that opens takes the focus some moments later.
	await page.clock.runFor(500);
	await expect(page.getByRole('menu').or(cancel(page))).toHaveCount(0);
	await expect(more(page)).toBeFocused();
	// A press that begins on the button opens it.
	await page.keyboard.press('Enter');
	await expect(page.getByRole('menuitem')).toHaveText([REVOKE, REMOVE]);
});

test('a revoked Machine has the date on its page and in its row, and can only be removed', async ({
	page,
	server
}) => {
	const one = await open(page, server);
	await choose(page, REVOKE);
	await confirm(page).click();
	const line = says(page, REVOKED);
	await expect(line).toBeFocused();
	await expectSeen(line);
	const old = says(page, 'Last report 1 h ago. What you see is from then.');
	await expectSeen(old);
	const place = async (part: typeof line) => (await part.boundingBox())?.y ?? NaN;
	expect(await place(line)).toBeLessThan(await place(old));
	expect(await place(old)).toBeLessThan(await place(detail(page).locator('dl')));

	const row = rows(page).first();
	await expect(row).toHaveText(/^\s*web-01\s*Agent revoked on 10 March 2026\s*$/);
	await expect(row.locator('svg[aria-hidden=true]')).toHaveCount(1);
	// The row stays in its place until the person updates the list.
	await expect(rows(page)).toContainText(['web-01', 'web-02', 'db-01']);
	await expectSeen(polite(page, '1 Machine changed group'));
	const navigation = page.getByRole('navigation', { name: 'Main' });
	await expect(navigation.getByRole('link', { name: 'Machines, 1 needs a check' })).toBeVisible();
	await list(page).getByRole('button', { name: 'Update the list' }).click();
	const groups = list(page).getByRole('heading', { level: 2 });
	await expect(groups).toHaveText(['To check 1', 'Reporting 2']);

	await page.reload();
	await expectSeen(line);
	// Only the person who revoked it goes to the line.
	await expect(line).not.toBeFocused();
	await more(page).click();
	await expect(page.getByRole('menuitem')).toHaveText([REMOVE]);
	await item(page, REMOVE).click();
	await confirm(page).click();
	await expect(rows(page)).toHaveCount(2);
	expect(server.machines.removals).toEqual([one.id]);
});

test('a revocation that Infra did is said also when the new list does not come', async ({
	page,
	server
}) => {
	await open(page, server);
	await choose(page, REVOKE);
	server.machines.answer = answers.databaseDown;
	// A screen reader follows only a region that was there before its text.
	await page
		.getByRole('status')
		.evaluateAll((regions) => regions.forEach((one) => one.setAttribute('data-was-there', '')));
	await confirm(page).click();
	await expectSeen(polite(page, 'The Agent is revoked.'));
	await expect(polite(page, 'The Agent is revoked.')).toHaveAttribute('data-was-there', '');
	await expect(title(page)).toBeFocused();
	await expect(says(page, REVOKE_SENTENCE)).toHaveCount(0);
	await expect(detail(page).getByRole('alert')).toHaveCount(0);
	// The line with the date takes its place.
	server.machines.answer = undefined;
	await letTimePass(page);
	await expectSeen(says(page, REVOKED));
	await expect(detail(page).locator('p.sr-only', { hasText: 'The Agent is revoked.' })).toHaveCount(
		1
	);
});

test('a list from before the revocation does not count', async ({ page, server }) => {
	await open(page, server);
	await choose(page, REVOKE);
	const before = structuredClone(server.machines.all);
	const old = hold((route) => route.fulfill({ json: { machines: before } }));
	server.machines.answer = old.answer;
	const { asked } = server.machines;
	// The page asks for the list by itself every 4 s, and this answer is slow.
	await expectAsked(server, asked + 1);
	server.machines.answer = undefined;
	await confirm(page).click();
	await expect(says(page, REVOKED)).toBeFocused();
	// Else the next list repairs what the old one did.
	await stopAsking(page);
	const answered = page.waitForResponse(/\/machines$/);
	old.release();
	await (await answered).finished();
	await page.clock.runFor(100);
	await expectSeen(says(page, REVOKED));
	await expect(rows(page).first()).toContainText('Agent revoked on 10 March 2026');
});

for (const width of [1440, 1023, 320]) {
	test(`after Remove there is the list with its filter, in a window of ${width}px`, async ({
		page,
		server
	}) => {
		await page.setViewportSize({ width, height: 900 });
		await open(page, server, '?q=web');
		await choose(page, REMOVE);
		await confirm(page).click();
		await expect(page).toHaveURL('/machines?q=web');
		await expect(rows(page)).toHaveCount(1);
		await expect(rows(page)).toContainText(['web-02']);
		await expectSeen(rows(page).first());
		await expect(pageTitle(page)).toBeFocused();
		await expect(polite(page, 'web-01 was removed')).toHaveCount(1);
		// The person did this, so there is nothing to update.
		await expect(list(page).getByRole('button', { name: 'Update the list' })).toHaveCount(0);
	});
}

test('a removed Machine leaves the page also when the new list does not come', async ({
	page,
	server
}) => {
	const one = await open(page, server);
	one.is_reporting = false;
	await page.reload();
	const navigation = page.getByRole('navigation', { name: 'Main' });
	await expect(navigation.getByRole('link', { name: 'Machines, 1 needs a check' })).toBeVisible();
	await choose(page, REMOVE);
	server.machines.answer = answers.databaseDown;
	await confirm(page).click();
	await expect(rows(page)).toHaveCount(2);
	await expect(navigation.getByRole('link', { name: 'Machines', exact: true })).toBeVisible();
	await expect(list(page).getByRole('button', { name: 'Update the list' })).toHaveCount(0);
});

test('a list from before the removal does not count', async ({ page, server }) => {
	await open(page, server);
	await choose(page, REMOVE);
	const before = structuredClone(server.machines.all);
	const old = hold((route) => route.fulfill({ json: { machines: before } }));
	server.machines.answer = old.answer;
	const { asked } = server.machines;
	await expectAsked(server, asked + 1);
	server.machines.answer = undefined;
	await confirm(page).click();
	await expect(rows(page)).toHaveCount(2);
	// Else the next list repairs what the old one did.
	await stopAsking(page);
	const answered = page.waitForResponse(/\/machines$/);
	old.release();
	await (await answered).finished();
	await page.clock.runFor(100);
	await expect(rows(page)).toHaveCount(2);
	await expect(list(page).getByRole('button', { name: 'Update the list' })).toHaveCount(0);
});

test('after the last Machine there are the steps to add one', async ({ page, server }) => {
	const one = await open(page, server);
	server.machines.all = [one];
	await page.reload();
	await expect(rows(page)).toHaveCount(1);
	await choose(page, REMOVE);
	await confirm(page).click();
	await expect(page).toHaveURL('/machines');
	await expectSeen(list(page).getByText('No Machines yet.'));
	await expectSeen(detail(page).getByRole('heading', { level: 2, name: 'Add a Machine' }));
	await expect(polite(page, 'web-01 was removed')).toHaveCount(1);
});

test('a list from before the removal of the last Machine does not bring it back', async ({
	page,
	server
}) => {
	const one = await open(page, server);
	server.machines.all = [one];
	await page.reload();
	await expect(rows(page)).toHaveCount(1);
	await choose(page, REMOVE);
	const old = hold((route) => route.fulfill({ json: { machines: [one] } }));
	server.machines.answer = old.answer;
	const { asked } = server.machines;
	await expectAsked(server, asked + 1);
	server.machines.answer = undefined;
	await confirm(page).click();
	await expectSeen(list(page).getByText('No Machines yet.'));
	// Else the next list repairs what the old one did.
	await stopAsking(page);
	const answered = page.waitForResponse(/\/machines$/);
	old.release();
	await (await answered).finished();
	await page.clock.runFor(100);
	await expectSeen(list(page).getByText('No Machines yet.'));
	await expect(rows(page)).toHaveCount(0);
	await expect(polite(page, 'joined')).toHaveCount(0);
});

test('without the right there is no menu', async ({ page, server }) => {
	const one = await open(page, server);
	server.session = { ...administrator, roles: [] };
	server.machines.answer = server.machines.list;
	server.machines.inventoryAnswer = (route) => route.fulfill({ json: { report: report() } });
	await page.goto(`/machines/${one.id}`);
	await expect(detail(page).locator('dl')).toBeVisible();
	await expectSeen(title(page));
	await expect(detail(page).getByRole('button')).toHaveCount(0);
});

test('facts that do not come leave the menu there', async ({ page, server }) => {
	const one = await open(page, server);
	server.machines.inventoryAnswer = answers.databaseDown;
	await page.reload();
	await expectSeen(detail(page).getByText('Infra cannot show this Machine.'));
	await choose(page, REVOKE);
	await confirm(page).click();
	await expect(says(page, REVOKED)).toBeFocused();
	await expect(rows(page).first()).toContainText('Agent revoked on 10 March 2026');
	expect(server.machines.revocations).toEqual([one.id]);
});

test('a session that ended leads from Confirm to the sign-in page', async ({ page, server }) => {
	await open(page, server);
	await choose(page, REVOKE);
	// Else the next question for the list finds it out.
	await stopAsking(page);
	server.session = undefined;
	await confirm(page).click();
	await expectSeen(page.getByText('Your session ended.', { exact: true }));
	expect(server.machines.all.map(({ revoked_at }) => revoked_at)).toEqual([null, null, null]);
});

test('a list without the Machine that comes before the answer to Confirm changes nothing', async ({
	page,
	server
}) => {
	const one = await open(page, server);
	await choose(page, REMOVE);
	const slow = hold((route) => route.fulfill({ status: 204 }));
	server.machines.removeAnswer = slow.answer;
	await confirm(page).click();
	await expect.poll(() => server.machines.removals).toEqual([one.id]);
	server.machines.remove(one.id);
	await expect(rows(page).first()).toContainText('Removed');
	// The page asks for the facts again, and the answer that the Machine is gone changes nothing either.
	const gone = page.waitForResponse(/\/inventory$/);
	await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
	expect((await gone).status()).toBe(404);
	await (await gone).finished();
	await page.evaluate(() => new Promise(requestAnimationFrame));
	await expectSeen(says(page, REMOVE_SENTENCE));
	slow.release();
	await expect(page).toHaveURL('/machines');
	await expect(rows(page)).toHaveCount(2);
	await expect(pageTitle(page)).toBeFocused();
	await expect(polite(page, 'web-01 was removed')).toHaveCount(1);
});
