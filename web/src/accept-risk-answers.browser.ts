// Browser tests: what the form "Accept the risk" says about a missing or wrong answer, and about each answer of Infra.
import type { Page } from '@playwright/test';
import { assessed, known } from './all-findings';
import { type Server, answers, expect, expectSeen, test } from './built-interface';
import { NOW, useServerClock } from './join-proofs';
import { letTimePass } from './machines';

const detail = (page: Page) => page.locator('main');
const send = (page: Page) =>
	detail(page).getByRole('button', { name: /^Accept (the risk|on \d+ Machines?)$/ });
const all = (page: Page) => detail(page).getByRole('radio', { name: /^On all/ });
const some = (page: Page) => detail(page).getByRole('radio', { name: 'Only on some Machines' });
const day = (page: Page) => detail(page).getByLabel(/^Until/);
const why = (page: Page) => detail(page).getByLabel(/^Why/);
const alert = (page: Page) => detail(page).getByRole('alert');
const REFUSED = 'Infra refused this and accepted nothing. Reload the page and try again.';
const WRONG_DAY = 'Enter a day from tomorrow to 10 March 2027.';

function plant(server: Server, names = ['web-01', 'web-02', 'web-03']) {
	server.allFindings.machines = names.map((name) => assessed(name));
	server.allFindings.findings = [known('CVE-1', { on: [...names] })];
}

async function open(page: Page) {
	await page.goto('/findings/CVE-1/accept');
	await expect(all(page)).toBeVisible();
}

async function fill(page: Page) {
	await all(page).check();
	await day(page).fill('2026-03-31');
	await why(page).fill('Freeze');
}

test('the button gives the reason, and a press moves the focus to the missing answer', async ({
	page,
	server
}) => {
	await useServerClock(page);
	plant(server);
	await open(page);
	const long = 'The reason has 1,001 characters, and at most 1,000 are possible.';
	const steps = [
		['Choose the Machines on which you accept the risk.', all(page), () => some(page).check()],
		[
			'Choose at least one Machine.',
			detail(page).getByRole('checkbox').first(),
			() => detail(page).getByRole('checkbox').first().check()
		],
		['Enter an end date.', day(page), () => day(page).fill('2026-03-10')],
		[WRONG_DAY, day(page), () => day(page).fill('2027-03-11')],
		[WRONG_DAY, day(page), () => day(page).fill('2027-03-10')],
		['Enter a reason.', why(page), () => why(page).fill('  ')],
		['Enter a reason.', why(page), () => why(page).fill('a'.repeat(1001))],
		[long, why(page), () => why(page).fill('a'.repeat(1000))]
	] as const;
	// The field says nothing before a press.
	await expect(all(page)).toHaveAccessibleDescription('');
	for (const [words, field, repair] of steps) {
		await expect(send(page)).toHaveAttribute('aria-disabled', 'true');
		await expect(send(page)).toHaveAccessibleDescription(words);
		await send(page).click({ force: true });
		await expect(field).toBeFocused();
		await expect(field).toHaveAccessibleDescription(words);
		await repair();
	}
	for (const [, field] of steps.slice(2)) await expect(field).toHaveAccessibleDescription('');
	await expect(send(page)).toHaveAttribute('aria-disabled', 'false');
	await expect(send(page)).toHaveAccessibleDescription('');
	expect(server.allFindings.acceptances).toHaveLength(0);
});

test('a Machine that is fixed leaves the choice, and a new one does not come in', async ({
	page,
	server
}) => {
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	await page.clock.pauseAt(start + 1000);
	plant(server);
	await open(page);
	await some(page).check();
	const boxes = detail(page).getByRole('checkbox');
	for (const box of await boxes.all()) await box.check();
	server.allFindings.machines.push(assessed('web-04'));
	server.allFindings.findings = [
		known('CVE-1', { on: ['web-02', 'web-03', 'web-04'] }),
		known('CVE-1', { on: ['web-01'], state: 'fixed' })
	];
	await letTimePass(page, 60_000);
	await expect(boxes).toHaveCount(2);
	for (const box of await boxes.all()) await expect(box).toBeChecked();
	await expect(all(page)).toHaveAccessibleName('On all 2 Machines');
	await day(page).fill('2026-03-31');
	await why(page).fill('Freeze');
	await send(page).click();
	await expect(page).toHaveURL('/findings/CVE-1');
	const ids = server.allFindings.machines.slice(1, 3).map(({ id }) => id);
	expect(server.allFindings.acceptances[0]?.machine_ids).toEqual(ids);
});

test('when one Machine is left, the form does not choose it', async ({ page, server }) => {
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	await page.clock.pauseAt(start + 1000);
	plant(server, ['web-01', 'web-02']);
	await open(page);
	await some(page).check();
	await detail(page)
		.getByRole('checkbox', { name: /^web-01/ })
		.check();
	await day(page).fill('2026-03-31');
	await why(page).fill('Freeze');
	server.allFindings.findings = [
		known('CVE-1', { on: ['web-02'] }),
		known('CVE-1', { on: ['web-01'], state: 'fixed' })
	];
	await letTimePass(page, 60_000);
	await expect(detail(page).getByRole('checkbox')).toHaveCount(1);
	await expect(detail(page).getByRole('checkbox')).not.toBeChecked();
	await expect(send(page)).toHaveAccessibleDescription('Choose at least one Machine.');
	await send(page).click({ force: true });
	expect(server.allFindings.acceptances).toHaveLength(0);
});

test('nothing left to accept, and an answer that is lost, ask for the Machines again', async ({
	page,
	server
}) => {
	await useServerClock(page);
	plant(server);
	await open(page);
	await fill(page);
	const { allFindings } = server;
	allFindings.acceptAnswer = (route) => route.fulfill({ json: { machine_count: 0 } });
	await send(page).click();
	await expect(alert(page)).toHaveText(/^Infra accepted nothing, because no chosen Machine/);
	await expect(why(page)).toHaveValue('Freeze');

	// Infra has it, and the answer did not come.
	allFindings.acceptAnswer = async (route) => {
		allFindings.acceptAnswer = undefined;
		allFindings.findings[0]!.accepted['web-01'] = {
			person: 'local_account',
			reason: 'Freeze',
			until: '2026-03-31'
		};
		await answers.networkError(route);
	};
	await send(page).click();
	await expect(alert(page)).toHaveText(
		'Infra gave no useful answer, and possibly has the acceptance. The Machines that are still here have none.'
	);
	await expect(all(page)).toHaveAccessibleName('On all 2 Machines');
	await expect(all(page)).toBeChecked();
	await expect(page).toHaveURL('/findings/CVE-1/accept');
});

test('a refusal says so, and the end date can be wrong by the clock of the Server', async ({
	page,
	server
}) => {
	await useServerClock(page);
	plant(server);
	await open(page);
	await fill(page);
	for (const answer of [answers.wrongOrigin, answers.invalidRequest]) {
		server.allFindings.acceptAnswer = answer;
		await send(page).click();
		await expect(alert(page)).toHaveText(REFUSED);
	}
	server.allFindings.acceptAnswer = (route) =>
		route.fulfill({
			status: 400,
			json: { error: { code: 'end_not_permitted', message: '', details: {} } }
		});
	await send(page).click();
	await expect(day(page)).toBeFocused();
	await expect(day(page)).toHaveAccessibleDescription(WRONG_DAY);
	await expect(alert(page)).toHaveCount(0);
	server.allFindings.acceptAnswer = answers.signedOut;
	server.session = undefined;
	await day(page).fill('2026-04-01');
	await send(page).click();
	await expectSeen(page.getByText('Your session ended.'));
});

test('without the longest time there is no form, and the sentence names the form', async ({
	page,
	server
}) => {
	await useServerClock(page);
	plant(server);
	server.allFindings.settings.answer = answers.databaseDown;
	await page.goto('/findings/CVE-1/accept');
	await expect(alert(page)).toHaveText('Infra cannot show this form.');
	await expect(day(page)).toHaveCount(0);
	server.allFindings.settings.answer = undefined;
	await detail(page).getByRole('button', { name: 'Try again' }).click();
	await expect(day(page)).toBeVisible();
});

test('Cancel opens the Overview, and nothing is saved', async ({ page, server }) => {
	await useServerClock(page);
	plant(server);
	await page.goto('/findings/CVE-1/accept?severity=high');
	await fill(page);
	await detail(page).getByRole('button', { name: 'Cancel' }).click();
	await expect(page).toHaveURL('/findings/CVE-1?severity=high');
	await expect(detail(page).getByRole('heading', { level: 2, name: 'CVE-1' })).toBeFocused();
	expect(server.allFindings.acceptances).toHaveLength(0);
	// The form of before is gone.
	await send(page).click();
	await expect(why(page)).toHaveValue('');
});
