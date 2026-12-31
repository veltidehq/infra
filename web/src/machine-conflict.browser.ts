// Browser tests: a Machine whose identity two Agents use: its row, its page with the steps, the badge, and what stays.
import type { Locator, Page } from '@playwright/test';
import { type Server, answers, expect, expectSeen, test } from './built-interface';
import { NOW } from './join-proofs';
import { inConflict, letTimePass, machine, report, reportedAgo, revoked } from './machines';

const WARNING = 'Two Agents use this identity. Infra starts nothing here.';
const FOUND =
	'Infra found this on 24 December 2026 at 09:12 and takes no more reports. The facts here can be from either Machine. If nobody copied this Machine, somebody else has its key.';
const SINCE = '2026-12-24T09:12:00.123456Z';
const ROW = 'Two Agents use this identity';
const HOW = 'To join again, first on the correct Machine:';
const STEPS = [
	/^\s*Stop the Agent there: sudo systemctl stop infra-agent\.\s*$/,
	/^\s*Delete \/var\/lib\/infra-agent\/identity\.json there\.\s*$/,
	/^\s*Add a Machine here, and run its command there\.\s*$/,
	/^\s*Open the new Machine\. When Infra asks if it is this one, answer ["“]Yes, continue its record["”]\. This ends the conflict and the shared key\.\s*$/,
	/^\s*When Infra does not ask, it is a new Machine\. Then remove this one\.\s*$/,
	/^\s*Only then, on the copy, do steps 1 to 3 and answer ["“]No, it is a new Machine["”], or delete the copy\.\s*$/
];

const list = (page: Page) => page.locator('section#list');
const detail = (page: Page) => page.locator('main');
const rows = (page: Page) => list(page).getByRole('listitem');
const groups = (page: Page) => list(page).getByRole('heading', { level: 2 });
const says = (page: Page, sentence: string) => detail(page).getByText(sentence, { exact: true });
const steps = (page: Page) => detail(page).getByRole('list').getByRole('listitem');
const stale = (page: Page) => detail(page).getByText('What you see is from then.');
const badge = (page: Page) =>
	page
		.getByRole('navigation', { name: 'Main' })
		.getByRole('link', { name: 'Machines, 1 needs a check' });
const icon = 'svg[aria-hidden=true]';
const top = async (part: Locator) => (await part.boundingBox())?.y ?? NaN;

/** The colour of this role in the theme that the page has now. */
const colorOf = (page: Page, role: string) =>
	page.evaluate((role) => {
		const probe = document.body.appendChild(document.createElement('i'));
		probe.style.color = `var(--${role})`;
		const { color } = getComputedStyle(probe);
		probe.remove();
		return color;
	}, role);
const lookOf = (part: Locator) =>
	part.evaluate((one) => [getComputedStyle(one).color, getComputedStyle(one).fontWeight]);

/** web-01 reported an hour ago, and web-02 is without a problem. From then on, only `letTimePass` lets the page ask. */
async function open(page: Page, server: Server, address: (id: string) => string) {
	const one = reportedAgo(machine('web-01'), 1);
	server.machines.all = [one, reportedAgo(machine('web-02'), 1)];
	server.machines.reports.set(one.id, report());
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	await page.clock.pauseAt(start + 1000);
	return { one, goto: () => page.goto(address(one.id)) };
}

/** Infra finds the second Agent. */
function find(server: Server) {
	const [one, ...others] = server.machines.all;
	server.machines.all = [inConflict(one!, SINCE), ...others];
}

test('the page says what happened, and how to join the correct Machine again', async ({
	page,
	server
}) => {
	const { goto } = await open(page, server, (id) => `/machines/${id}`);
	find(server);
	await goto();
	const warning = says(page, WARNING);
	await expectSeen(warning);
	await expectSeen(says(page, FOUND));
	await expectSeen(says(page, HOW));
	await expect(steps(page)).toHaveText(STEPS);
	// A person does them in this order, and a screen reader says their numbers.
	await expect(detail(page).locator('ol > li')).toHaveCount(STEPS.length);
	await expect(steps(page).first()).toHaveCSS('list-style-type', 'decimal');
	const command = detail(page).getByText('sudo systemctl stop infra-agent', { exact: true });
	await expect(command).toHaveCSS('font-family', /IBM Plex Mono/);
	const [color, weight] = await lookOf(warning);
	expect([color, weight]).toEqual([await colorOf(page, 'clay'), '500']);

	// The last facts stay below the words, and they are not old yet.
	const facts = detail(page).locator('dl');
	await expect(facts).toContainText('6.8.0-88-generic');
	await expect(facts).toBeVisible();
	const places = [warning, says(page, FOUND), says(page, HOW), steps(page).first(), facts];
	const tops: number[] = [];
	for (const place of places) tops.push(await top(place));
	expect(tops).toEqual([...tops].sort((one, other) => one - other));
	expect(new Set(tops).size).toBe(places.length);
	await expect(stale(page)).toHaveCount(0);
	// Nothing here ends the conflict. The page of the new Machine does.
	await expect(detail(page).getByRole('button')).toHaveText(['More']);
});

test('the row has a triangle and words, and the Machine is in To check and in the badge', async ({
	page,
	server
}) => {
	const { goto } = await open(page, server, () => '/machines');
	await goto();
	await expect(groups(page)).toHaveText(['Up to date 2']);
	find(server);
	await letTimePass(page);
	const row = rows(page).first();
	await expect(row).toHaveText(new RegExp(`^\\s*web-01\\s*${ROW}\\s*$`));
	await expect(row.locator(icon)).toHaveCount(1);
	// A triangle. The words of old data have a clock and another colour.
	expect(await row.locator(icon).locator('path').getAttribute('d')).toMatch(/^M12 4 2\.8 20h/);
	const words = row.getByText(ROW, { exact: true });
	expect(await lookOf(words)).toEqual([await colorOf(page, 'clay'), '500']);
	await expect(badge(page)).toBeVisible();
	const line = list(page).getByRole('status').filter({ hasText: '1 Machine changed' });
	await expectSeen(line);
	await list(page).getByRole('button', { name: 'Update the list' }).click();
	await expect(groups(page)).toHaveText(['To check 1', 'Up to date 1']);
	await expect(rows(page)).toContainText(['web-01', 'web-02']);
	await expect(rows(page).last()).toContainText('Last report 1 h ago');
});

test('an open page shows the conflict without a reload, and each new list keeps it', async ({
	page,
	server
}) => {
	const { one, goto } = await open(page, server, (id) => `/machines/${id}`);
	await goto();
	await expect(detail(page).locator('dl')).toBeVisible();
	await expect(says(page, WARNING)).toHaveCount(0);
	find(server);
	await letTimePass(page);
	await expectSeen(says(page, WARNING));
	const { asked } = server.machines;
	await letTimePass(page);
	expect(server.machines.asked).toBeGreaterThan(asked);
	await expectSeen(says(page, WARNING));
	// Also when Infra is away for some time.
	server.machines.answer = answers.databaseDown;
	await letTimePass(page);
	await expectSeen(says(page, WARNING));
	server.machines.answer = undefined;

	// 3 h later, the facts are old too. Their line comes after the words about the conflict.
	server.machines.all = [inConflict(reportedAgo(one, 3), SINCE)];
	await letTimePass(page);
	const old = says(page, 'Last report 3 h ago. What you see is from then.');
	await expectSeen(old);
	await expectSeen(says(page, WARNING));
	expect(await top(steps(page).last())).toBeLessThan(await top(old));
	expect(await top(old)).toBeLessThan(await top(detail(page).locator('dl')));
	await expect(rows(page).first()).toHaveText(new RegExp(`^\\s*web-01\\s*${ROW}\\s*$`));
});

test('an open page gets the last report from before the conflict', async ({ page, server }) => {
	const { one, goto } = await open(page, server, (id) => `/machines/${id}`);
	await goto();
	await expect(detail(page).locator('dl')).toContainText('6.8.0-88-generic');
	const last = { reported_at: '2026-03-10T09:11:00.123456Z', running_kernel: '6.8.0-91-generic' };
	server.machines.reports.set(one.id, report({ ...last, next_kernel: null }));
	find(server);
	await letTimePass(page);
	await expectSeen(says(page, WARNING));
	await expect(detail(page).locator('dl')).toContainText('6.8.0-91-generic');
});

test('the page has the words also when the facts cannot come', async ({ page, server }) => {
	const { goto } = await open(page, server, (id) => `/machines/${id}`);
	find(server);
	server.machines.inventoryAnswer = answers.databaseDown;
	await goto();
	await expectSeen(detail(page).getByText('Infra cannot show this Machine.'));
	await expectSeen(says(page, WARNING));
	await expect(steps(page)).toHaveText(STEPS);
});

test('a Machine in conflict that another person removes has the word Removed in its row', async ({
	page,
	server
}) => {
	const { one, goto } = await open(page, server, () => '/machines');
	find(server);
	await goto();
	await expect(rows(page).first()).toContainText(ROW);
	server.machines.remove(one.id);
	await letTimePass(page);
	await expect(rows(page).first()).toHaveText(/^\s*web-01\s*Removed\s*$/);
});

test('a revoked Agent has only the words of its revocation', async ({ page, server }) => {
	const { one, goto } = await open(page, server, (id) => `/machines/${id}`);
	// NOTE: the Server leaves the conflict out then. The page must not depend on it.
	server.machines.all = [{ ...revoked(one), conflict_since: SINCE }];
	await goto();
	await expectSeen(detail(page).getByText(/^This Agent was revoked on 10 March 2026/));
	await expect(detail(page).getByText(/Two Agents/)).toHaveCount(0);
	await expect(detail(page).locator('ol')).toHaveCount(0);
	await expect(rows(page)).toHaveText([/^\s*web-01\s*Agent revoked on 10 March 2026\s*$/]);
});

test('a Machine in conflict can be revoked and removed', async ({ page, server }) => {
	const { one, goto } = await open(page, server, (id) => `/machines/${id}`);
	find(server);
	await goto();
	await expectSeen(says(page, WARNING));
	await page.clock.resume();
	const choose = async (name: string) => {
		await detail(page).getByRole('button', { name: /^More/ }).click();
		await page.getByRole('menuitem', { name }).click();
		await detail(page).getByRole('button', { name: 'Confirm' }).click();
	};
	await choose('Revoke the Agent');
	await expectSeen(detail(page).getByText(/^This Agent was revoked on/));
	await expect(says(page, WARNING)).toHaveCount(0);
	await choose('Remove the Machine');
	await expect(rows(page)).toHaveCount(1);
	expect(server.machines.removals).toEqual([one.id]);
	await expect(badge(page)).toHaveCount(0);
});

test('a conflict before the first report has its words too', async ({ page, server }) => {
	const { goto, one } = await open(page, server, (id) => `/machines/${id}`);
	server.machines.all = [inConflict(machine('web-01'), SINCE)];
	server.machines.all[0]!.id = one.id;
	server.machines.reports.clear();
	await goto();
	await expectSeen(says(page, WARNING));
	await expect(steps(page)).toHaveText(STEPS);
	await expect(rows(page)).toHaveText([new RegExp(`^\\s*web-01\\s*${ROW}\\s*$`)]);
	// The Agent sends no first report now.
	await expect(detail(page).getByText(/^There is no report yet/)).toHaveCount(0);
});

test.describe('in a time zone that is behind UTC', () => {
	test.use({ timezoneId: 'America/New_York' });

	test('the page has the day and the time of this browser', async ({ page, server }) => {
		const { goto } = await open(page, server, (id) => `/machines/${id}`);
		const [one, ...others] = server.machines.all;
		server.machines.all = [inConflict(one!, '2026-12-24T03:12:00.123456Z'), ...others];
		await goto();
		const found = FOUND.replace('24 December 2026 at 09:12', '23 December 2026 at 22:12');
		await expectSeen(says(page, found));
	});
});
