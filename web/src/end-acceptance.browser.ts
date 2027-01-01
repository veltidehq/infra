// Browser tests: End now for a decision on the Overview of a CVE: its confirmation, what changes at once, and each answer of Infra.
import type { Page } from '@playwright/test';
import { assessed, known, risk } from './all-findings';
import {
	type Server,
	administrator,
	answers,
	countLimeButtons,
	expect,
	expectSeen,
	historyEntry,
	hold,
	test
} from './built-interface';
import { useServerClock } from './join-proofs';
import { affectedOf, detailOf } from './one-vulnerability';

const list = (page: Page) => page.locator('section#list');
const rows = (page: Page) => list(page).getByRole('listitem');
const detail = (page: Page) => page.locator('main');
const decisions = (page: Page) =>
	detail(page).getByRole('list', { name: 'Accepted risks' }).getByRole('listitem');
const endNow = (page: Page, until = '31 Mar') =>
	detail(page).getByRole('button', { name: `End now: the acceptance until ${until}` });
const button = (page: Page, name: string) =>
	detail(page).getByRole('button', { name, exact: true });
const title = (page: Page) => detail(page).getByRole('heading', { level: 2, name: 'CVE-1' });
const badge = (page: Page) =>
	page.getByRole('navigation', { name: 'Main' }).locator('a[href*="/findings"] span[aria-hidden]');
const EFFECT = 'The Findings on 2 Machines are in the Main List again at once.';
const FAILED = 'Infra did not confirm the end, and possibly has it. Try again.';
const ENDED = 'The acceptance ended.';

/** One decision on two Machines, and a later one on the third. */
function plant(server: Server) {
	const names = ['web-01', 'web-02', 'web-03'];
	server.allFindings.machines = names.map((name) => assessed(name));
	const first = risk('Payment <b>freeze</b>', '2026-03-31');
	const accepted = {
		'web-01': first,
		'web-02': first,
		'web-03': risk('Only inside', '2026-04-30')
	};
	server.allFindings.findings = [known('CVE-1', { severity: 'critical', on: names, accepted })];
}

test('a person ends one decision, and the list, the badge and the CVE follow at once', async ({
	page,
	server
}) => {
	await useServerClock(page);
	plant(server);
	await page.goto('/findings/CVE-1');
	await expect(decisions(page)).toHaveText([
		/^Local account, until 31 Mar: Payment <b>freeze<\/b>\s*On 2 Machines\s*End now$/,
		/^Local account, until 30 Apr: Only inside\s*On 1 Machine\s*End now$/
	]);
	await expect(rows(page)).toHaveCount(0);
	await expect(badge(page)).toHaveCount(0);
	expect(await countLimeButtons(page)).toBe(0);

	// The confirmation takes the place of the button, and Cancel gives it back.
	await endNow(page).click();
	await expect(detail(page).getByText(EFFECT)).toBeFocused();
	await expect(endNow(page)).toHaveCount(0);
	await button(page, 'Cancel').click();
	await expect(endNow(page)).toBeFocused();
	expect(server.allFindings.ends).toEqual([]);

	await endNow(page).click();
	// Two presses are one request.
	const late = hold((route) => {
		server.allFindings.endAnswer = undefined;
		server.allFindings.ends.pop();
		return server.allFindings.end(route, administrator);
	});
	server.allFindings.endAnswer = late.answer;
	await button(page, 'Confirm').click();
	await button(page, 'Ending…').click({ force: true });
	await expect.poll(() => server.allFindings.ends.length).toBe(1);
	late.release();
	await expect(page.getByRole('status').filter({ hasText: ENDED })).toBeAttached();
	await expect(title(page)).toBeFocused();
	await expect(decisions(page)).toHaveText([/Only inside/]);
	await expect(rows(page)).toHaveText([/Back since 10 Mar: somebody ended the acceptance\./]);
	await expectSeen(list(page).getByText('1 Accepted Finding is not in this list.'));
	await expect(badge(page)).toHaveText('1');
	const first = detail(page).getByRole('list', { name: 'Machines' }).getByRole('listitem');
	await expect(first.filter({ hasText: 'web-01' })).toContainText('Back since 10 Mar');
	await expect(detail(page).locator('dl')).toContainText(/Risk accepted\s*On 1 of 3 Machines/);

	// Without the last decision, the part is gone.
	await endNow(page, '30 Apr').click();
	await expectSeen(
		detail(page).getByText('The Finding on 1 Machine is in the Main List again at once.')
	);
	await button(page, 'Confirm').click();
	await expect(decisions(page)).toHaveCount(0);
	await expect(detail(page).getByRole('heading', { name: 'Accepted risks' })).toHaveCount(0);
});

test('an answer from before the end that comes after it changes nothing', async ({
	page,
	server
}) => {
	await useServerClock(page);
	plant(server);
	await page.goto('/findings/CVE-1');
	await expect(decisions(page)).toHaveCount(2);
	const { allFindings } = server;
	const { findings, machines } = allFindings;
	const before = detailOf('CVE-1', findings, machines);
	const old = { machines: affectedOf('CVE-1', findings, machines) };
	const late = hold((route) =>
		route.fulfill({ json: route.request().url().endsWith('/machines') ? old : before })
	);
	let held = 0;
	let given = 0;
	allFindings.detailAnswer = allFindings.affectedAnswer = async (route) => {
		held += 1;
		await late.answer(route);
		given += 1;
	};
	// As the question of each minute.
	await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
	await expect.poll(() => held).toBe(2);
	allFindings.detailAnswer = allFindings.affectedAnswer = undefined;
	await endNow(page).click();
	await button(page, 'Confirm').click();
	await expect(decisions(page)).toHaveText([/Only inside/]);
	const first = detail(page).getByRole('list', { name: 'Machines' }).getByRole('listitem');
	await expect(first.filter({ hasText: 'web-01' })).toContainText('Back since 10 Mar');

	late.release();
	await expect.poll(() => given).toBe(2);
	await page.evaluate(() => new Promise((resolve) => setTimeout(resolve, 100)));
	await expect(decisions(page)).toHaveText([/Only inside/]);
	await expect(first.filter({ hasText: 'web-01' })).toContainText('Back since 10 Mar');
});

test('a lost answer says so, and Cancel asks what Infra has', async ({ page, server }) => {
	await useServerClock(page);
	plant(server);
	await page.goto('/findings/CVE-1');
	await endNow(page).click();
	const { allFindings } = server;
	allFindings.endAnswer = answers.databaseDown;
	await button(page, 'Confirm').click();
	await expect(detail(page).getByRole('alert')).toHaveText(FAILED);
	// Infra has it, and the answer did not come.
	allFindings.endAnswer = async (route) => {
		const { accepted } = allFindings.findings[0]!;
		delete accepted['web-01'];
		delete accepted['web-02'];
		await answers.networkError(route);
	};
	await button(page, 'Try again').click();
	await expect.poll(() => allFindings.ends.length).toBe(2);
	await expect(detail(page).getByRole('alert')).toHaveText(FAILED);
	await button(page, 'Cancel').click();
	await expect(decisions(page)).toHaveText([/Only inside/]);
	await expect(title(page)).toBeFocused();
});

test('an answer that comes on another tab changes the list and the CVE too', async ({
	page,
	server
}) => {
	await useServerClock(page);
	plant(server);
	await page.goto('/findings/CVE-1');
	await endNow(page).click();
	const { allFindings } = server;
	const late = hold((route) => {
		allFindings.endAnswer = undefined;
		return allFindings.end(route, administrator);
	});
	allFindings.endAnswer = late.answer;
	await button(page, 'Confirm').click();
	await expect.poll(() => allFindings.ends.length).toBe(1);
	const history = detail(page).getByRole('link', { name: 'History' });
	await history.click();
	await expect(page).toHaveURL('/findings/CVE-1/history');
	late.release();
	await expect(rows(page)).toHaveText([/Back since 10 Mar/]);
	await expect(page.getByRole('status').filter({ hasText: ENDED })).toBeAttached();
	await expect(title(page)).not.toBeFocused();
	await detail(page).getByRole('link', { name: 'Overview' }).click();
	await expect(decisions(page)).toHaveText([/Only inside/]);
});

test('without the right, the decisions are there and have no button', async ({ page, server }) => {
	plant(server);
	server.session = { ...administrator, roles: [] };
	// NOTE: the real server gives nothing to a person without a Role. Here the answer comes, so only the right decides.
	const { allFindings } = server;
	const handle = allFindings.handle.bind(allFindings);
	allFindings.handle = (route) => handle(route, administrator);
	await page.goto('/findings/CVE-1');
	await expect(decisions(page)).toHaveCount(2);
	await expect(decisions(page).getByRole('button')).toHaveCount(0);
});

test('the History has the end of an acceptance and a new longest time', async ({
	page,
	server
}) => {
	await useServerClock(page);
	const ended = { vulnerability_id: 'CVE-1', reason: 'Freeze', until: '2026-03-31' };
	const at = (minute: number) => `2026-03-10T09:${minute}:00.000000Z`;
	server.history = [
		historyEntry(at(12), 'risk_ended', 'local_account', null, false, ended),
		historyEntry(at(11), 'acceptance_limit_changed', 'local_account', null, false, null, 3),
		historyEntry(at(10), 'risk_ended', 'not_signed_in', 'signed_out')
	];
	await page.goto('/history');
	await expect(rows(page)).toHaveText([
		/^Acceptance of a risk ended 09:12 Local account CVE-1, until 31 March 2026: Freeze\s*$/,
		/^Longest time for an accepted risk changed 09:11 Local account\s+At most 3 months\s*$/,
		/^End of the acceptance of a risk refused 09:10 Not signed in\s+There was no session\.\s*$/
	]);
});
