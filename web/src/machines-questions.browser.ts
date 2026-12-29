// Browser tests: the questions that the open page Machines asks again: no answer yet, a failure, and another page.
import type { Page } from '@playwright/test';
import { type Server, answers, expect, expectSeen, hold, test } from './built-interface';
import { NOW, joinCommand } from './join-proofs';
import { badMachine, letTimePass, machine } from './machines';

const NO_MACHINES = 'No Machines yet.';

const list = (page: Page) => page.locator('section#list');
const detail = (page: Page) => page.locator('main');
const rows = (page: Page) => list(page).getByRole('listitem');
const line = (page: Page, sentence: string) =>
	list(page)
		.getByRole('status')
		.filter({ hasText: new RegExp(`^\\s*${sentence}`) });
const addMachine = (page: Page) => page.getByRole('button', { name: 'Add a Machine', exact: true });
const button = (page: Page, name: string) =>
	detail(page).getByRole('button', { name, exact: true });
const codeBlock = (page: Page) =>
	detail(page).locator('pre, code').filter({ hasText: 'infra-agent join' }).first();
const band = (page: Page) => page.getByRole('alert');

/** Opens the page. NOTE: the clock stands still, so only `letTimePass` lets the page ask again. */
async function open(page: Page) {
	await page.goto('/machines');
	await expect(rows(page).or(page.getByText(NO_MACHINES)).first()).toBeVisible();
}
/** Creates a proof in the steps that are open. */
async function showCommand(page: Page) {
	await button(page, 'Create a proof to join').click();
	await button(page, 'Create').click();
	await expectSeen(codeBlock(page));
}
// NOTE: compares in the test and gives only yes or no, so that no message of a failure has a proof.
const isCommandShown = async (page: Page, server: Server) =>
	(await codeBlock(page).textContent())?.trim() === joinCommand(server.joining.tokens.at(-1) ?? '');

test.beforeEach(async ({ page }) => {
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	await page.clock.pauseAt(start + 1000);
});

test('a later question changes nothing before its answer', async ({ page, server }) => {
	server.machines.all = [machine('web-01')];
	await open(page);
	await addMachine(page).focus();
	const asked = server.machines.asked;
	const held = hold(server.machines.list);
	server.machines.answer = held.answer;
	// The page asks each 4 s and waits 5 s for an answer, so its next time to ask comes while this one is open.
	await letTimePass(page, 8000);
	expect(server.machines.asked, 'one question at a time').toBe(asked + 1);
	await expect(rows(page)).toHaveCount(1);
	await expect(page.locator('[aria-busy=true]')).toHaveCount(0);
	await expect(list(page).locator('[aria-hidden=true] div:empty')).toHaveCount(0);
	await expect(addMachine(page)).toBeFocused();
	held.release();
});

test('when Infra is away, the rows and the line stay, and only the band says it', async ({
	page,
	server
}) => {
	server.machines.all = [machine('web-01')];
	await open(page);
	server.machines.all.push(machine('web-02'));
	await letTimePass(page);
	await expectSeen(line(page, '1 new Machine joined'));

	server.machines.answer = answers.networkError;
	server.answer = answers.networkError;
	// The layout asks for the state of the Server each 30 s.
	await letTimePass(page, 30_000);
	await expect(band(page)).toHaveText("Infra can't be reached. What you see is from 09:12.");
	await expect(list(page).getByRole('alert')).toHaveCount(0);
	await expect(rows(page)).toContainText(['web-01']);
	await expectSeen(line(page, '1 new Machine joined'));
	await expectSeen(addMachine(page));

	server.machines.answer = undefined;
	server.answer = answers.ready;
	server.machines.all.push(machine('web-03'));
	await letTimePass(page, 30_000);
	await expect(band(page)).toHaveCount(0);
	await expectSeen(line(page, '2 new Machines joined'));
	await expect(rows(page)).toHaveCount(1);
});

for (const { name, answer } of [
	{ name: 'a network error', answer: answers.networkError },
	{ name: 'a database that is away', answer: answers.databaseDown },
	{ name: 'a page of a proxy', answer: answers.proxyPage },
	{ name: 'a Machine without a name', answer: badMachine({ name: undefined }) }
]) {
	test(`a later question that gives ${name} keeps the command, and the page asks again`, async ({
		page,
		server
	}) => {
		await open(page);
		await showCommand(page);
		server.machines.answer = answer;
		// The second question shows that the page read the first answer and goes on.
		for (const question of ['the first question', 'the second question']) {
			const { asked } = server.machines;
			await letTimePass(page);
			await expect.poll(() => server.machines.asked, question).toBeGreaterThan(asked);
		}
		expect(await isCommandShown(page, server), 'the command stays').toBe(true);
		await expectSeen(page.getByText(NO_MACHINES, { exact: true }));
		await expect(page.getByRole('alert')).toHaveCount(0);

		server.machines.answer = undefined;
		server.machines.all.push(machine('web-01'));
		await letTimePass(page);
		await expect(rows(page)).toHaveCount(1);
		expect(await isCommandShown(page, server), 'the command stays').toBe(true);
	});
}

test('another page asks for the Machines every 30 s', async ({ page, server }) => {
	await open(page);
	// A page change needs a clock that goes on.
	await page.clock.resume();
	await page.getByRole('link', { name: 'History' }).click();
	await expect(page.getByRole('heading', { level: 1, name: 'History' })).toBeVisible();
	// The question after the page change.
	await expect.poll(() => server.machines.asked).toBeGreaterThan(1);
	const { asked } = server.machines;
	await letTimePass(page, 60_000);
	const more = server.machines.asked - asked;
	expect(more, 'in 60 s').toBeGreaterThanOrEqual(1);
	expect(more, 'in 60 s').toBeLessThanOrEqual(3);
});
