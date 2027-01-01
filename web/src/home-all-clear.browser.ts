// Browser tests: when nothing is left on Home, how many Machines this covers, and what Infra does not know.
import type { Page } from '@playwright/test';
import { known, risk } from './all-findings';
import { answers, countLime, expect, expectSeen, test } from './built-interface';
import { assessment } from './findings';
import { type Machine, machine, reportedAgo } from './machines';
import { plantHome } from './pretend-home';
import { DAY, activeSince } from './vulnerability-data';

const list = (page: Page) => page.locator('section#list');
const detail = (page: Page) => page.locator('main');
const sentence = (page: Page) => list(page).locator('header').getByRole('paragraph');
const title = (page: Page, name: string) =>
	detail(page).getByRole('heading', { level: 2, name, exact: true });
const lime = (page: Page) => page.locator('section#list, main').locator('a, button');
const notAssessed = (page: Page) =>
	detail(page).getByRole('list', { name: 'Not assessed' }).getByRole('listitem');
const numberOf = (page: Page, state: string) =>
	detail(page)
		.getByRole('list', { name: 'Machines' })
		.getByRole('link', { name: new RegExp(`^${state} `) });
const CLEAR = 'Nothing needs you today';

const good = (count: number): Machine[] =>
	Array.from({ length: count }, (_, place) => reportedAgo(machine(`web-${place + 1}`), 1));
const without = (name: string, state: 'no_data' | 'no_packages'): Machine => ({
	...reportedAgo(machine(name), 1),
	assessment: assessment({ state, finding_count: null, update_count: null })
});
const unknownUpdates: Machine = {
	...reportedAgo(machine('db-09'), 1),
	assessment: assessment({ update_count: null })
};

test('the all-clear covers all Machines, and has no lime action', async ({ page, server }) => {
	plantHome(server, good(48), [known('CVE-1', { on: ['web-1'] })]);
	await page.goto('/');
	await expect(sentence(page)).toHaveText('Nothing needs you today. This covers all 48 Machines.');
	await expectSeen(title(page, CLEAR));
	await expect(title(page, 'Across all Machines')).toBeVisible();
	expect(await countLime(lime(page))).toBe(0);
	await expect(numberOf(page, 'Not assessed')).toHaveText(/0 Machines$/);
	await expect(list(page).getByRole('heading', { level: 2 })).toHaveText(['Open Findings']);
});

test('Machines without an answer are counted and named, and the all-clear leaves them out', async ({
	page,
	server
}) => {
	const waiting = machine('new-01');
	plantHome(server, [
		...good(45),
		without('fed-01', 'no_data'),
		without('old-01', 'no_packages'),
		waiting
	]);
	await page.goto('/');
	await expect(sentence(page)).toHaveText(
		'Nothing needs you today. This covers 45 of 48 Machines.'
	);
	await expect(numberOf(page, 'Not assessed')).toHaveText(/3 Machines$/);
	await expect(notAssessed(page)).toHaveText([
		/^fed-01\s+No vulnerability data$/,
		/^old-01\s+Packages unknown$/,
		/^new-01\s+Not matched yet$/
	]);
	await notAssessed(page).getByRole('link', { name: 'fed-01' }).click();
	await expectSeen(title(page, 'fed-01'));
});

test('unknown updates are not assessed too, and above three there is only the number', async ({
	page,
	server
}) => {
	const others = ['a', 'b', 'c'].map((name) => without(name, 'no_data'));
	plantHome(server, [...good(2), unknownUpdates, ...others]);
	await page.goto('/');
	// Its vulnerabilities are known.
	await expect(sentence(page)).toContainText('This covers 3 of 6 Machines.');
	await expect(numberOf(page, 'Not assessed')).toHaveText(/4 Machines$/);
	await expect(notAssessed(page)).toHaveCount(0);
	await numberOf(page, 'Not assessed').click();
	await expect(page).toHaveURL('/machines?state=not-assessed');
	await expect(list(page).getByRole('listitem')).toHaveCount(4);
});

test('without an assessed Machine, there is no all-clear and no number of vulnerabilities', async ({
	page,
	server
}) => {
	plantHome(server, [without('fed-01', 'no_data'), without('fed-02', 'no_data')]);
	await page.goto('/');
	await expect(sentence(page)).toHaveText(
		'2 Machines are not assessed. Their vulnerabilities are unknown, not absent.'
	);
	await expect(notAssessed(page)).toHaveCount(2);
	await expect(page.getByText(/Nothing needs|No vulnerability needs|\d Finding/)).toHaveCount(0);
	await expect(title(page, 'Across all Machines')).toBeVisible();
	expect(await countLime(lime(page))).toBe(0);
});

test('accepted risks need no attention, and their number is there', async ({ page, server }) => {
	plantHome(server, good(1), [
		known('CVE-1', { severity: 'critical', on: ['web-1'], accepted: { 'web-1': risk() } })
	]);
	await page.goto('/');
	await expect(sentence(page)).toHaveText('Nothing needs you today. This covers 1 Machine.');
	await expectSeen(list(page).getByText('1 Accepted Finding is not in these numbers.'));
});

test('old data is said beside the all-clear', async ({ page, server }) => {
	plantHome(server, good(2));
	server.data.state.active = activeSince(9 * DAY);
	await page.goto('/');
	await expectSeen(
		list(page).getByText('The data is 9 days old. Newer vulnerabilities are missing here.')
	);
	await expectSeen(detail(page).getByText('Vulnerability Data 9 days old'));
});

test('without an assessed Machine, a Machine to check still has the lime action', async ({
	page,
	server
}) => {
	const silent = { ...without('fed-01', 'no_data'), is_reporting: false };
	plantHome(server, [silent]);
	await page.goto('/');
	await expect(sentence(page)).toContainText('1 Machine needs a check.');
	expect(await countLime(list(page).getByRole('link', { name: 'Check 1 Machine' }))).toBe(1);
	expect(await countLime(lime(page))).toBe(1);
});

test('without the age of the data, there is no all-clear', async ({ page, server }) => {
	plantHome(server, good(2));
	server.data.answer = answers.databaseDown;
	await page.goto('/');
	await expect(sentence(page)).toHaveText(
		'No vulnerability needs attention. No Machine needs a check.'
	);
	await expect(page.getByText(/Nothing needs you/)).toHaveCount(0);
});
