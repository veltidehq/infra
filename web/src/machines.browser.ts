// Browser tests: the page Machines, its two steps, the button for people with the right, and each first answer.
import type { Locator, Page } from '@playwright/test';
import {
	administrator,
	answers,
	countLimeButtons,
	expect,
	expectSeen,
	hold,
	test
} from './built-interface';
import { badMachine, machine } from './machines';

const SUMMARY = 'Each Machine that joined Infra is here.';
const NO_MACHINES = 'No Machines yet.';
const ASK = 'Ask an Administrator to add one.';
const FAILED = 'Infra cannot show the Machines.';
const CREATE_PROOF = 'Create a proof to join';
/** The number in front can be a part of the text, or only a marker of the list. */
const INSTALL = /^\s*(1\.?)?\s*Install the Agent package\.?\s*$/;
const RUN = /^\s*(2\.?)?\s*Run this command\.?\s*$/;

const sidebar = (page: Page) => page.getByRole('navigation', { name: 'Main' });
const list = (page: Page) => page.locator('section#list');
const detail = (page: Page) => page.locator('main');
const rows = (page: Page) => list(page).getByRole('listitem');
const stepsTitle = (page: Page) =>
	detail(page).getByRole('heading', { level: 2, name: 'Add a Machine', exact: true });
const stepTitles = (page: Page) => detail(page).getByRole('heading', { level: 3 });
const createProof = (page: Page) => page.getByRole('button', { name: CREATE_PROOF });
const addMachine = (page: Page) => page.getByRole('button', { name: 'Add a Machine', exact: true });
const close = (page: Page) => detail(page).getByRole('button', { name: 'Close', exact: true });
const tryAgain = (page: Page) => page.getByRole('button', { name: 'Try again' });
const busy = (page: Page) =>
	page.locator('section#list[aria-busy=true], section#list [aria-busy=true]');
/** The bars that stand for the Machines until they come. */
const skeleton = (page: Page) => list(page).locator('[aria-hidden=true] div:empty');

/** The names are not in the order of the alphabet, so a page that sorts them fails. */
const machines = () => [
	machine('web-02', '2025-07-01T08:05:30.123456Z'),
	machine('db-01', '2026-12-26T09:12:00.000000Z'),
	machine('web-01', '2026-12-26T09:12:00.000001Z')
];

const top = async (locator: Locator) => (await locator.boundingBox())?.y ?? NaN;

/** The two steps are open, with nothing else in them. */
async function expectSteps(page: Page) {
	await expectSeen(stepsTitle(page));
	await expect(stepTitles(page)).toHaveText([INSTALL, RUN]);
	await expectSeen(createProof(page));
	// The button is a part of the second step.
	expect(await top(createProof(page))).toBeGreaterThan(await top(stepTitles(page).last()));
	expect(await countLimeButtons(page)).toBe(1);
	await expect(page.getByRole('dialog')).toHaveCount(0);
}

async function expectNoSteps(page: Page) {
	await expect(stepTitles(page).filter({ hasText: /Agent package|command/ })).toHaveCount(0);
	await expect(createProof(page)).toHaveCount(0);
	expect(await countLimeButtons(page)).toBe(0);
}

test('without a Machine the page shows the two steps', async ({ page, server }) => {
	await page.goto('/');
	const link = sidebar(page).getByRole('link', { name: 'Machines' });
	await link.click();
	await expect(page).toHaveURL('/machines');
	await expect(page).toHaveTitle('Machines - Infra');
	await expect(link).toHaveAttribute('aria-current', 'page');
	await expectSeen(page.getByRole('heading', { level: 1, name: 'Machines', exact: true }));
	await expectSeen(list(page).getByText(SUMMARY, { exact: true }));
	await expectSeen(list(page).getByText(NO_MACHINES, { exact: true }));
	await expect(rows(page)).toHaveCount(0);
	await expectSteps(page);
	// The steps are always open here, so nothing opens or closes them.
	await expect(addMachine(page).or(close(page))).toHaveCount(0);
	await expect(page.getByText(ASK)).toHaveCount(0);
	await expect(page.getByRole('alert')).toHaveCount(0);
	expect(server.machines.asked).toBeGreaterThanOrEqual(1);
});

test('the first step names the documentation, and no step has a link or a file', async ({
	page
}) => {
	await page.goto('/machines');
	await expectSteps(page);
	await expectSeen(detail(page).getByText(/documentation.+package source/));
	await expect(detail(page).getByRole('link').or(detail(page).locator('a'))).toHaveCount(0);
	const files = 'a[download], [href*=".deb"], [href*=".rpm"], [src*=".deb"], [src*=".rpm"]';
	await expect(page.locator(files)).toHaveCount(0);
});

test('a row has the name of the Machine and the time of its join, the first that joined first', async ({
	page,
	server
}) => {
	server.machines.all = machines();
	await page.goto('/machines');
	// London has summer time on 1 July.
	const said = [
		['web-02', 'Joined on 1 July 2025, 09:05', '2025-07-01T08:05:30.123Z'],
		['db-01', 'Joined on 26 December 2026, 09:12', '2026-12-26T09:12:00.000Z'],
		['web-01', 'Joined on 26 December 2026, 09:12', '2026-12-26T09:12:00.000Z']
	] as const;
	await expect(rows(page)).toHaveCount(said.length);
	for (const [number, [name, joined, time]] of said.entries()) {
		const row = rows(page).nth(number);
		await expectSeen(row.getByText(name, { exact: true }));
		await expect(row).toContainText(joined);
		await expectSeen(row.getByRole('time'));
		await expect(row.getByRole('time')).toHaveAttribute('datetime', time);
	}
	// A row opens nothing in this version.
	await expect(rows(page).getByRole('link').or(rows(page).getByRole('button'))).toHaveCount(0);
	await expect(page.getByText(NO_MACHINES)).toHaveCount(0);
	await expect(page.getByRole('alert')).toHaveCount(0);
});

test.describe('in a time zone that is not UTC', () => {
	test.use({ timezoneId: 'Pacific/Auckland' });

	test('a Machine has the day and the time of the browser', async ({ page, server }) => {
		server.machines.all = [machine('web-01', '2026-12-26T11:30:00.000000Z')];
		await page.goto('/machines');
		await expect(rows(page)).toContainText(['Joined on 27 December 2026, 00:30']);
	});
});

test('two Machines with the same name each have a row', async ({ page, server }) => {
	server.machines.all = [machine('web-01'), machine('web-01')];
	await page.goto('/machines');
	await expect(rows(page)).toContainText(['web-01', 'web-01']);
});

test('Add a Machine opens the same steps', async ({ page, server }) => {
	server.machines.all = machines();
	await page.goto('/machines');
	await expectSeen(addMachine(page));
	await expect(list(page).getByRole('button')).toHaveText(['Add a Machine']);
	expect(await top(addMachine(page))).toBeGreaterThan(await top(rows(page).last()));
	await expect(stepsTitle(page).or(close(page))).toHaveCount(0);
	await expectNoSteps(page);

	await addMachine(page).focus();
	await page.keyboard.press('Enter');
	await expect(stepsTitle(page)).toBeFocused();
	await expectSteps(page);
	await expect(page).toHaveURL('/machines');
	await expect(rows(page)).toHaveCount(3);

	await close(page).click();
	await expect(addMachine(page)).toBeFocused();
	await expect(stepsTitle(page).or(close(page))).toHaveCount(0);
	await expectNoSteps(page);
});

test('an Enter that a person holds on Close does not open the steps again', async ({
	page,
	server
}) => {
	server.machines.all = machines();
	await page.goto('/machines');
	await addMachine(page).click();
	await close(page).focus();
	await page.keyboard.down('Enter');
	await expect(addMachine(page)).toBeFocused();
	await page.keyboard.down('Enter');
	await page.keyboard.up('Enter');
	await page.evaluate(() => new Promise(requestAnimationFrame));
	await expect(addMachine(page)).toBeFocused();
	await expect(stepsTitle(page)).toHaveCount(0);
});

for (const { name, all, says } of [
	{ name: 'with Machines', all: machines(), says: 'web-02' },
	{ name: 'without a Machine', all: [], says: ASK }
]) {
	test(`without the right there is no button and no step, ${name}`, async ({ page, server }) => {
		server.session = { ...administrator, roles: [] };
		server.machines.all = all;
		// A later Role can see the Machines and not add one. The real server refuses a person without a Role.
		server.machines.answer = server.machines.list;
		await page.goto('/machines');
		await expectSeen(page.getByText(says, { exact: true }));
		await expect(rows(page)).toHaveCount(all.length);
		await expect(addMachine(page).or(close(page))).toHaveCount(0);
		await expectNoSteps(page);
		await expect(page.getByRole('alert')).toHaveCount(0);
	});
}

test('without an answer about the session, the page keeps the steps', async ({ page, server }) => {
	// Nobody knows the Roles then, and the Server decides in all cases.
	server.sessionAnswer = answers.databaseDown;
	await page.goto('/machines');
	await expectSeen(createProof(page));
	await expect(stepTitles(page)).toHaveText([INSTALL, RUN]);
	await expect(page.getByText(ASK)).toHaveCount(0);
});

test('the page shows a skeleton until the first answer', async ({ page, server }) => {
	const held = hold(server.machines.list);
	server.machines.answer = held.answer;
	await page.goto('/machines');
	await expect(busy(page)).toHaveCount(1);
	await expectSeen(skeleton(page).first());
	await expectSeen(skeleton(page).last());
	const colour = (locator: Locator) =>
		locator.evaluate((element) => getComputedStyle(element).backgroundColor);
	expect(await colour(skeleton(page).first())).not.toBe(await colour(list(page)));
	await expectSeen(list(page).getByText(SUMMARY, { exact: true }));
	// Nobody knows yet if there is a Machine, so the page offers nothing.
	await expect(page.getByText(NO_MACHINES).or(addMachine(page))).toHaveCount(0);
	await expect(page.getByRole('alert')).toHaveCount(0);
	await expectNoSteps(page);

	held.release();
	await expectSeen(list(page).getByText(NO_MACHINES, { exact: true }));
	await expect(busy(page).or(skeleton(page))).toHaveCount(0);
	await expectSteps(page);
});

for (const { name, answer } of [
	{ name: 'a database that is away', answer: answers.databaseDown },
	{ name: 'a page of a proxy', answer: answers.proxyPage },
	{ name: 'an answer of another program', answer: answers.otherProgram },
	{ name: 'a Machine without a name', answer: badMachine({ name: undefined }) },
	// Without the alert, the page cannot say the day, and fails.
	{ name: 'a Machine with a time that is no time', answer: badMachine({ joined_at: 'no time' }) },
	{ name: 'no answer in 5 s', answer: answers.silence }
]) {
	test(`${name} gives an alert with Try again`, async ({ page, server }) => {
		server.machines.all = machines();
		server.machines.answer = answer;
		await page.goto('/machines');
		// The page waits 5 s for an answer.
		await expect(page.getByRole('alert')).toBeVisible({ timeout: 15_000 });
		await expect(page.getByRole('alert')).toHaveText(FAILED);
		await expect(list(page).getByRole('alert')).toHaveCount(1);
		await expectSeen(page.getByRole('alert'));
		await expectSeen(tryAgain(page));
		await expect(rows(page)).toHaveCount(0);
		// The page does not know if there is a Machine, so it offers nothing, and Try again is grey.
		await expect(page.getByText(NO_MACHINES).or(addMachine(page))).toHaveCount(0);
		await expectNoSteps(page);
		await expect(page.getByText('message-of-the-server')).toHaveCount(0);

		server.machines.answer = undefined;
		await tryAgain(page).click();
		await expect(rows(page)).toHaveCount(3);
		await expect(page.getByRole('alert')).toHaveCount(0);
		// The button with the focus went away.
		await expect(page.locator('body')).not.toBeFocused();
	});
}

test('Try again says that it tries, and says a second failure again', async ({ page, server }) => {
	const trying = page.getByRole('button', { name: 'Trying…' });
	server.machines.answer = answers.databaseDown;
	await page.goto('/machines');
	const first = await page.getByRole('alert').elementHandle();
	const held = hold(answers.databaseDown);
	server.machines.answer = held.answer;
	await tryAgain(page).focus();
	await page.keyboard.press('Enter');
	await expectSeen(trying);
	await expect(trying).toHaveAttribute('aria-disabled', 'true');
	expect(await countLimeButtons(page)).toBe(0);
	held.release();
	await expect(tryAgain(page)).toBeFocused();
	await expect(page.getByRole('alert')).toHaveText(FAILED);
	// A screen reader says the sentence again only when the alert is a new element.
	expect(await first?.evaluate((alert) => alert.isConnected)).toBe(false);
});

for (const size of [
	{ width: 1023, height: 900 },
	{ width: 320, height: 640 }
]) {
	test(`a window of ${size.width}px shows the list and then the steps, with nothing cut off`, async ({
		page,
		server
	}) => {
		// The longest name that the Agent and the Server permit. It has no place to break.
		const longest = 'a'.repeat(64);
		server.machines.all = [machine(longest), machine('web-01')];
		await page.setViewportSize(size);
		await page.goto('/machines');
		await expectSeen(rows(page).first().getByText(longest, { exact: true }));
		await addMachine(page).click();
		await expect(stepsTitle(page)).toBeFocused();
		await expect(stepTitles(page)).toHaveText([INSTALL, RUN]);
		const above = await list(page).boundingBox();
		const below = await detail(page).boundingBox();
		expect(below?.y).toBeGreaterThanOrEqual((above?.y ?? 0) + (above?.height ?? Infinity));
		for (const shown of [rows(page).last(), stepTitles(page).last(), createProof(page)]) {
			await shown.scrollIntoViewIfNeeded();
			await expectSeen(shown);
		}
		// A button can be wider than its place and still be whole, so only the window and an element that clips cut off.
		const cutOff = await page.locator('section#list *, main *').evaluateAll((elements) =>
			elements
				.filter((one) => {
					const clips = getComputedStyle(one).overflowX !== 'visible' && one.clientWidth > 1;
					const isOutside = one.getBoundingClientRect().right > innerWidth;
					return isOutside || (clips && one.scrollWidth > one.clientWidth);
				})
				.map((one) => one.textContent)
		);
		expect(cutOff).toEqual([]);
		const content = await page.evaluate(() => document.documentElement.scrollWidth);
		expect(content).toBeLessThanOrEqual(size.width);
	});
}
