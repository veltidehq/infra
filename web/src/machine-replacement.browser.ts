// Browser tests: the question "Is this the new web-09?" on the page of a Machine, its row and its badge.
import type { Locator } from '@playwright/test';
import { administrator, countLimeButtons, expect, expectSeen, test } from './built-interface';
import { NOW } from './join-proofs';
import {
	askedAbout,
	inConflict,
	letTimePass,
	machine,
	report,
	reportedAgo,
	revoked
} from './machines';
import {
	QUESTION,
	REASON,
	INTRODUCTION,
	EFFECTS,
	NEW_NAME,
	CAUTION,
	ASK_SOMEBODY,
	CONTINUED,
	list,
	detail,
	rows,
	groups,
	title,
	says,
	effects,
	yes,
	no,
	facts,
	badge,
	polite,
	top,
	open
} from './replacement-question';

test('the page asks the question and lists the effects before the two answers', async ({
	page,
	server
}) => {
	await open(page, server);
	for (const sentence of [QUESTION, REASON, INTRODUCTION, CAUTION]) {
		await expectSeen(says(page, sentence));
	}
	await expect(effects(page)).toHaveText(EFFECTS);
	await expectSeen(yes(page));
	await expectSeen(no(page));
	const places = [
		says(page, QUESTION),
		says(page, REASON),
		says(page, INTRODUCTION),
		effects(page).first(),
		effects(page).last(),
		says(page, CAUTION),
		yes(page),
		facts(page)
	];
	const tops: number[] = [];
	for (const place of places) tops.push(await top(place));
	expect(tops).toEqual([...tops].sort((one, other) => one - other));
	expect(new Set(tops).size).toBe(places.length);
	// Neither of the two answers is the usual one.
	expect(await countLimeButtons(page)).toBe(0);
	const look = (button: Locator) =>
		button.evaluate((one) => [getComputedStyle(one).backgroundColor, getComputedStyle(one).color]);
	expect(await look(yes(page))).toEqual(await look(no(page)));
	await expect(says(page, ASK_SOMEBODY)).toHaveCount(0);
	expect(server.machines.continuations).toEqual([]);
	expect(server.machines.refusedReplacements).toEqual([]);
});

test('the page says it when the record gets another name', async ({ page, server }) => {
	await open(page, server, { name: 'web-10' });
	await expectSeen(says(page, QUESTION));
	await expect(effects(page)).toHaveCount(EFFECTS.length + 1);
	await expectSeen(says(page, NEW_NAME));
	for (const words of [...EFFECTS, REASON, CAUTION]) await expectSeen(says(page, words));
	await yes(page).click();
	// The words are about the record that the person knows.
	await expect(polite(page, CONTINUED)).toHaveCount(1);
	await expect(title(page, 'web-10')).toBeFocused();
	await expect(rows(page)).toContainText(['web-10', 'web-02']);
});

test('the page names no revocation when the old Agent is revoked already', async ({
	page,
	server
}) => {
	const { old } = await open(page, server);
	server.machines.all = server.machines.all.map((one) => (one.id === old.id ? revoked(old) : one));
	await page.reload();
	await expectSeen(says(page, QUESTION));
	await expect(effects(page)).toHaveText(EFFECTS.filter((effect) => !/ is revoked /.test(effect)));
});

test('the page and the row ask also while the old Machine reports, and when the filter hides it', async ({
	page,
	server
}) => {
	const { old } = await open(page, server, { query: '?state=to-check' });
	server.machines.all = server.machines.all.map((one) =>
		one.id === old.id ? reportedAgo(old, 1) : one
	);
	await page.reload();
	await expectSeen(says(page, QUESTION));
	await expectSeen(says(page, REASON.replace('5 h ago', '1 h ago')));
	await expectSeen(yes(page));
	await expectSeen(no(page));
	await expect(rows(page)).toHaveCount(1);
	await expect(rows(page)).toContainText(QUESTION);
});

test('a question about a Machine that never reported has no time of a report', async ({
	page,
	server
}) => {
	const { old } = await open(page, server);
	server.machines.reports.delete(old.id);
	server.machines.all = server.machines.all.map((one) =>
		one.id === old.id ? { ...machine('web-09', old.joined_at), id: old.id } : one
	);
	await letTimePass(page);
	await expect(says(page, REASON)).toHaveCount(0);
	const reason = detail(page).getByText(/^This Machine has the same hardware ID as web-09,/);
	await expectSeen(reason);
	await expect(reason).toContainText('joined on 3 March 2026');
	await expect(reason).toContainText('Infra starts nothing here until somebody decides.');
	await expect(reason).not.toContainText(/\bago\b|null|undefined|NaN|Invalid/);
});

test('the row has a question mark and the question, and only the new Machine is in To check', async ({
	page,
	server
}) => {
	const longest = 'a'.repeat(64);
	const old = reportedAgo(machine(longest), 1);
	const one = reportedAgo(machine('web-10'), 1);
	server.machines.all = [old, one, reportedAgo(machine('web-02'), 1)];
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	await page.clock.pauseAt(start + 1000);
	await page.goto('/machines');
	await expect(groups(page)).toHaveText(['Up to date 3']);
	const height = async (row: Locator) => (await row.boundingBox())?.height;
	const before = await height(rows(page).nth(1));

	server.machines.all = [old, askedAbout(one, old), server.machines.all[2]!];
	await letTimePass(page);
	const row = rows(page).nth(1);
	const words = row.getByText(`Is this the new ${longest}?`, { exact: true });
	await expectSeen(words);
	await expect(row).not.toContainText('Last report');
	// One line, also with the longest name, so no row moves while the person reads.
	expect(await height(row)).toBe(before);
	expect(await height(rows(page).nth(2))).toBe(before);
	const cut = await words.evaluate((one) => [
		getComputedStyle(one).textOverflow,
		one.scrollWidth > one.clientWidth
	]);
	expect(cut).toEqual(['ellipsis', true]);
	const icon = row.locator('svg[aria-hidden=true]');
	await expect(icon).toHaveCount(1);
	// A question mark in a circle, and not the clock of old data.
	expect(await icon.locator('path').getAttribute('d')).toMatch(
		/^M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM9\.4 9\.6/
	);
	const amber = await page.evaluate(() => {
		const probe = document.body.appendChild(document.createElement('i'));
		probe.style.color = 'var(--amber)';
		const { color } = getComputedStyle(probe);
		probe.remove();
		return color;
	});
	await expect(words).toHaveCSS('color', amber);

	await expect(badge(page, 'Machines, 1 needs a check')).toBeVisible();
	await expectSeen(polite(page, '1 Machine changed'));
	await list(page).getByRole('button', { name: 'Update the list' }).click();
	await expect(groups(page)).toHaveText(['To check 1', 'Up to date 2']);
	await expect(rows(page)).toContainText(['web-10', longest, 'web-02']);
	await expect(rows(page).nth(1)).toContainText('Last report 1 h ago');
	await expect(list(page).getByText(/^Is this the new/)).toHaveCount(1);
	// The page has the room for the whole name.
	await page.goto(`/machines/${one.id}`);
	const whole = detail(page).getByText(`Is this the new ${longest}?`, { exact: true });
	await expectSeen(whole);
	await expect(whole).not.toHaveCSS('text-overflow', 'ellipsis');
});

test('without the right, the question is there and has no buttons', async ({ page, server }) => {
	const { one } = await open(page, server);
	server.session = { ...administrator, roles: [] };
	server.machines.answer = server.machines.list;
	server.machines.inventoryAnswer = (route) => route.fulfill({ json: { report: report() } });
	await page.goto(`/machines/${one.id}`);
	await expectSeen(says(page, QUESTION));
	await expectSeen(says(page, REASON));
	await expectSeen(says(page, ASK_SOMEBODY));
	await expect(detail(page).getByRole('button')).toHaveCount(0);
	await expect(rows(page).filter({ hasText: QUESTION })).toHaveCount(1);
});

test('the end and the conflict of the new Agent come before the question', async ({
	page,
	server
}) => {
	const { one } = await open(page, server);
	// NOTE: the Server leaves the question out then. The page must not depend on it.
	for (const { state, words, says } of [
		{
			state: inConflict(one),
			words: 'Two Agents use this identity',
			says: /^Two Agents use this identity\. Infra/
		},
		{
			state: revoked(one),
			words: 'Agent revoked on 10 March 2026',
			says: /^This Agent was revoked on/
		}
	]) {
		server.machines.all = [...server.machines.all.slice(0, 2), state];
		await page.reload();
		await expect(rows(page).filter({ hasText: words })).toHaveCount(1);
		await expect(facts(page)).toBeVisible();
		await expectSeen(detail(page).getByText(says));
		await expect(page.getByText(QUESTION)).toHaveCount(0);
		await expect(yes(page).or(no(page))).toHaveCount(0);
	}
	// A question comes before the words about old data, which stay on the page.
	server.machines.all = [...server.machines.all.slice(0, 2), reportedAgo(one, 5)];
	await page.reload();
	await expect(rows(page).filter({ hasText: QUESTION })).toHaveCount(1);
	await expectSeen(says(page, QUESTION));
	const stale = says(page, 'Last report 5 h ago. What you see is from then.');
	await expectSeen(stale);
	expect(await top(yes(page))).toBeLessThan(await top(stale));
});

test.describe('in a time zone that is behind UTC', () => {
	test.use({ timezoneId: 'America/New_York' });

	test('the question has the day of this browser', async ({ page, server }) => {
		const { old } = await open(page, server);
		server.machines.all = server.machines.all.map((one) =>
			one.id === old.id ? { ...one, joined_at: '2026-03-03T03:30:00.123456Z' } : one
		);
		await page.reload();
		await expectSeen(says(page, REASON.replace('3 March 2026', '2 March 2026')));
	});
});
