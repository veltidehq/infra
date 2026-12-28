// Browser tests: what interrupts the open page Machines: a lost Role or session, a hidden page, a held key, a second question.
import type { Page } from '@playwright/test';
import {
	administrator,
	answers,
	countLimeButtons,
	expect,
	expectSeen,
	hold,
	test
} from './built-interface';
import { NOW } from './join-proofs';
import { letTimePass, machine } from './machines';

const NO_MACHINES = 'No Machines yet.';
const FAILED = 'Infra cannot show the Machines.';

const list = (page: Page) => page.locator('section#list');
const detail = (page: Page) => page.locator('main');
const rows = (page: Page) => list(page).getByRole('listitem');
const button = (page: Page, name: string) =>
	detail(page).getByRole('button', { name, exact: true });
const addMachine = (page: Page) => page.getByRole('button', { name: 'Add a Machine', exact: true });
const createProof = (page: Page) => button(page, 'Create a proof to join');
const tryAgain = (page: Page) => page.getByRole('button', { name: 'Try again', exact: true });
const secondStep = (page: Page) =>
	detail(page).getByRole('heading', { level: 3, name: /Run this command/ });
const endField = (page: Page) => detail(page).locator('input[type="datetime-local"]');

/** Opens the page. From then on, only `letTimePass` moves its clock. */
async function openWithStoppedClock(page: Page) {
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	await page.clock.pauseAt(start + 1000);
	await page.goto('/machines');
	await expect(rows(page).or(page.getByText(NO_MACHINES)).first()).toBeVisible();
}

const setVisibility = (page: Page, state: DocumentVisibilityState) =>
	page.evaluate((value) => {
		Object.defineProperty(document, 'visibilityState', { value, configurable: true });
		document.dispatchEvent(new Event('visibilitychange'));
	}, state);

test('a hidden page does not ask, and shows the Machine when it is visible again', async ({
	page,
	server
}) => {
	await openWithStoppedClock(page);
	await setVisibility(page, 'hidden');
	const { asked } = server.machines;
	server.machines.all.push(machine('web-01'));
	await letTimePass(page, 30_000);
	expect(server.machines.asked).toBe(asked);
	await expect(rows(page)).toHaveCount(0);

	// The clock stands still, so only the return to the page can ask.
	await setVisibility(page, 'visible');
	await expect.poll(() => server.machines.asked).toBe(asked + 1);
	await expect(rows(page)).toHaveCount(1);
	server.machines.all.push(machine('web-02'));
	await letTimePass(page);
	await expectSeen(list(page).getByText('1 new Machine joined'));
});

test('a session that ended leads to the sign-in page at the next question', async ({
	page,
	server
}) => {
	await openWithStoppedClock(page);
	server.session = undefined;
	await letTimePass(page);
	await expectSeen(page.getByText('Your session ended.', { exact: true }));
	await expect(list(page)).toHaveCount(0);
});

test('a list that Infra refuses after a lost Role takes the steps and the button away', async ({
	page,
	server
}) => {
	server.machines.all = [machine('web-01')];
	await openWithStoppedClock(page);
	await addMachine(page).click();
	await expectSeen(createProof(page));
	// The real server refuses the next question, and only then the page asks for the Roles.
	server.session = { ...administrator, roles: [] };
	await letTimePass(page);
	await expect(addMachine(page).or(createProof(page)).or(secondStep(page))).toHaveCount(0);
});

test('a Role that a person lost before Create closes the steps', async ({ page, server }) => {
	server.machines.answer = server.machines.list;
	await page.goto('/machines');
	await createProof(page).click();
	// The form opens after an answer about the session, which must still have the Role.
	await expect(endField(page)).toBeVisible();
	server.session = { ...administrator, roles: [] };
	await button(page, 'Create').click();
	await expectSeen(page.getByText('Ask an Administrator to add one.', { exact: true }));
	await expect(endField(page).or(createProof(page)).or(secondStep(page))).toHaveCount(0);
	await expect(page.getByRole('alert')).toHaveCount(0);
});

test('after a failed first answer, only Try again asks', async ({ page, server }) => {
	server.machines.answer = answers.databaseDown;
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	await page.clock.pauseAt(start + 1000);
	await page.goto('/machines');
	await expect(page.getByRole('alert')).toHaveText(FAILED);
	server.machines.answer = undefined;
	await letTimePass(page);
	expect(server.machines.asked).toBe(1);
	await expect(tryAgain(page)).toBeVisible();
	await tryAgain(page).click();
	await expectSeen(page.getByText(NO_MACHINES, { exact: true }));
	expect(server.machines.asked).toBe(2);
});

test('Try again asks one time, says that it tries, and says a second failure again', async ({
	page,
	server
}) => {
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
	// A second press must not ask a second time.
	await page.keyboard.press('Enter');
	held.release();
	await expect(tryAgain(page)).toBeFocused();
	expect(server.machines.asked).toBe(2);
	await expect(page.getByRole('alert')).toHaveText(FAILED);
	// A screen reader says the sentence again only when the alert is a new element.
	expect(await first?.evaluate((alert) => alert.isConnected)).toBe(false);
});

test('an Enter that a person holds on Cancel does not open the form again', async ({ page }) => {
	await page.goto('/machines');
	await createProof(page).click();
	await button(page, 'Cancel').focus();
	await page.keyboard.down('Enter');
	await expect(createProof(page)).toBeFocused();
	await page.keyboard.down('Enter');
	await page.keyboard.up('Enter');
	await page.evaluate(() => new Promise(requestAnimationFrame));
	await expect(createProof(page)).toBeFocused();
	await expect(endField(page)).toHaveCount(0);
});
