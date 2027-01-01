// Browser tests: the panel Actions in Settings with the longest time for an accepted risk, and the form that follows it.
import type { Page } from '@playwright/test';
import { assessed, known } from './all-findings';
import {
	administrator,
	answers,
	countLimeButtons,
	expect,
	expectSeen,
	hold,
	test
} from './built-interface';
import { useServerClock } from './join-proofs';

const PATH = '/settings/actions';
const detail = (page: Page) => page.locator('main');
const field = (page: Page) => detail(page).getByLabel(/^Longest time for an accepted risk/);
const save = (page: Page) => detail(page).getByRole('button', { name: /^(Save|Saving…)$/ });
const row = (page: Page) => page.locator('section#list').getByRole('link', { name: /^Actions/ });
const alert = (page: Page) => detail(page).getByRole('alert');
const PROBLEM = 'Enter a whole number from 1 to 24.';
const EFFECT = 'It applies to new acceptances. The ones that are there keep their end date.';

test('an Administrator changes the longest time', async ({ page, server }) => {
	const { settings } = server.allFindings;
	await page.goto('/settings');
	await expect(row(page)).toContainText('Longest time for an accepted risk');
	await row(page).click();
	await expect(page).toHaveURL(PATH);
	await expect(page).toHaveTitle('Actions - Settings - Infra');
	await expect(field(page)).toHaveValue('12');
	await expectSeen(detail(page).getByText(EFFECT));
	await expect(field(page)).toHaveAccessibleDescription(EFFECT);
	expect(await countLimeButtons(page)).toBe(1);

	for (const wrong of ['', '0', '25', '1.5', 'three']) {
		await field(page).fill(wrong);
		await save(page).click();
		await expect(field(page)).toBeFocused();
		await expect(field(page)).toHaveAccessibleDescription(`${PROBLEM} ${EFFECT}`);
	}
	expect(settings.sent).toEqual([]);

	await field(page).fill('3');
	const late = hold((route) => {
		settings.changeAnswer = undefined;
		settings.sent.pop();
		return settings.handle(route, administrator);
	});
	settings.changeAnswer = late.answer;
	await field(page).press('Enter');
	await expect(save(page)).toHaveText('Saving…');
	await field(page).press('Enter');
	late.release();
	await expect(detail(page).getByRole('status')).toHaveText('Saved: at most 3 months.');
	expect(settings.sent).toEqual([3]);
	await expect(field(page)).toHaveAccessibleDescription(EFFECT);
	// Another text in the field is not saved yet.
	await field(page).fill('4');
	await expect(detail(page).getByRole('status')).toHaveText('');
	await page.reload();
	await expect(field(page)).toHaveValue('3');
});

test('a refusal and a lost answer say what Infra has', async ({ page, server }) => {
	const { settings } = server.allFindings;
	settings.answer = answers.databaseDown;
	await page.goto(PATH);
	await expect(alert(page)).toHaveText('Infra cannot show this setting.');
	settings.answer = undefined;
	await detail(page).getByRole('button', { name: 'Try again' }).click();
	await expect(field(page)).toHaveValue('12');
	await expect(detail(page).getByRole('heading', { level: 2, name: 'Actions' })).toBeFocused();
	await field(page).fill('6');
	for (const [answer, words] of [
		[answers.wrongOrigin, 'Infra refused this and changed nothing. Reload the page and try again.'],
		[
			answers.networkError,
			'Infra gave no useful answer, and possibly has the new number. Try again.'
		]
	] as const) {
		settings.changeAnswer = answer;
		await save(page).click();
		await expect(alert(page)).toHaveText(words);
		await expect(field(page)).toHaveValue('6');
	}
	settings.changeAnswer = undefined;
	server.session = undefined;
	await save(page).click();
	await expectSeen(page.getByText('Your session ended.'));
});

test('without the right, Settings has no row Actions and its address does not exist', async ({
	page,
	server
}) => {
	server.session = { ...administrator, roles: [] };
	await page.goto('/settings');
	await expect(page.locator('section#list').getByRole('link')).toHaveText([
		/^\s*Vulnerability Data/,
		/^\s*Personal/
	]);
	await page.goto(PATH);
	await expect(
		page.getByRole('heading', { level: 1, name: 'This page does not exist.' })
	).toBeVisible();
	await expect(field(page)).toHaveCount(0);
});

test('the form for an accepted risk takes its last day from the Server', async ({
	page,
	server
}) => {
	await useServerClock(page);
	const { allFindings } = server;
	allFindings.settings.months = 6;
	allFindings.machines = [assessed('web-01')];
	allFindings.findings = [known('CVE-1', { is_exploited: true })];
	await page.goto('/findings/CVE-1/accept');
	const day = detail(page).getByLabel(/^Until/);
	await expect(day).toHaveAccessibleName('Until when, a day in UTC, at most 10 September 2026');
	await expect(day).toHaveAttribute('max', '2026-09-10');
	// It is exploited already, so this cannot end it.
	await expectSeen(
		detail(page).getByText(
			'It ends earlier if the Finding is Fixed or Closed, if its severity increases, if somebody ends it, or if the Machine gets a new Agent.'
		)
	);

	// Somebody changes the limit while the form is open.
	allFindings.settings.months = 3;
	await day.fill('2026-09-10');
	await detail(page).getByLabel(/^Why/).fill('Freeze');
	const send = detail(page).getByRole('button', { name: 'Accept on 1 Machine' });
	await send.click();
	await expect(day).toBeFocused();
	await expect(day).toHaveAccessibleDescription('Enter a day from tomorrow to 10 June 2026.');
	await expect(detail(page).getByLabel(/^Why/)).toHaveValue('Freeze');
	await expect(alert(page)).toHaveCount(0);
	await day.fill('2026-06-10');
	await send.click();
	await expect(page).toHaveURL('/findings/CVE-1');
	expect(allFindings.acceptances.map(({ until }) => until)).toEqual(['2026-09-10', '2026-06-10']);
	// Without the setting, the form has no last day, so it is not there.
	allFindings.findings.push(known('CVE-2'));
	allFindings.settings.answer = answers.databaseDown;
	await page.goto('/findings/CVE-2/accept');
	await expect(alert(page)).toBeVisible();
	await expect(day).toHaveCount(0);
});
