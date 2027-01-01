// Browser tests: both answers to "Is this the new web-09?", an answer that gets lost or comes too late, and another person.
import { administrator, answers, expect, expectSeen, hold, test } from './built-interface';
import {
	askedAbout,
	inConflict,
	letTimePass,
	machine,
	report,
	reportedAgo,
	stopAsking
} from './machines';
import {
	QUESTION,
	EFFECTS,
	ASK_SOMEBODY,
	CONTINUED,
	KEPT,
	CLOSED,
	list,
	detail,
	rows,
	title,
	says,
	effects,
	yes,
	no,
	alert,
	facts,
	badge,
	polite,
	answersOfAPerson,
	open,
	isGone
} from './replacement-question';

for (const width of [1440, 320]) {
	test(`Yes opens the page of the old record, in a window of ${width}px`, async ({
		page,
		server
	}) => {
		await page.setViewportSize({ width, height: 900 });
		const { old, one } = await open(page, server, { query: '?q=web' });
		// A screen reader follows only a region that was there before its text.
		await page
			.getByRole('status')
			.evaluateAll((all) => all.forEach((one) => one.setAttribute('data-was-there', '')));
		await yes(page).click();
		await expect(page).toHaveURL(`/machines/${old.id}?q=web`);
		await expect(title(page)).toBeFocused();
		await expect(polite(page, CONTINUED)).toHaveCount(1);
		await expect(polite(page, CONTINUED)).toHaveAttribute('data-was-there', '');
		// The record has the new facts and the date of its own join.
		await expect(facts(page)).toContainText('6.14.0-37-generic');
		await expect(facts(page)).toContainText('3 March 2026');
		await isGone(page);
		const body = { machine_id: old.id };
		expect(server.machines.continuations).toEqual([{ id: one.id, body }]);
		expect(server.machines.refusedReplacements).toEqual([]);

		await expect(list(page).getByText('web-09', { exact: true })).toHaveCount(1);
		await expect(list(page).getByText('web-02', { exact: true })).toHaveCount(1);
		await expect(badge(page, 'Machines')).toHaveCount(1);
		await expect(page.getByText('Infra did not find this.')).toHaveCount(0);
	});
}

for (const width of [1440, 320]) {
	test(`No keeps the new Machine, and the question goes away, in a window of ${width}px`, async ({
		page,
		server
	}) => {
		await page.setViewportSize({ width, height: 900 });
		const { one } = await open(page, server);
		await no(page).click();
		await isGone(page);
		await expect(title(page)).toBeFocused();
		await expect(polite(page, KEPT)).toHaveCount(1);
		await expect(page).toHaveURL(`/machines/${one.id}`);
		expect(server.machines.refusedReplacements).toEqual([one.id]);
		expect(server.machines.continuations).toEqual([]);
		await expect(facts(page)).toContainText('6.14.0-37-generic');
		await expect(list(page).getByText(QUESTION)).toHaveCount(0);
		await expect(list(page).getByText('Last report less than 1 min ago')).toHaveCount(1);
		await page.reload();
		// The date of the join comes with the list, as the question does.
		await expect(facts(page)).toContainText('9 March 2026');
		await isGone(page);
	});
}

test('No with another name says which Machine is new', async ({ page, server }) => {
	await open(page, server, { name: 'web-10' });
	await no(page).click();
	await isGone(page);
	await expect(polite(page, 'web-10 is a new Machine.')).toHaveCount(1);
});

test('No moves the focus to the title also when the button did not have it, as in Safari', async ({
	page,
	server
}) => {
	await open(page, server);
	await no(page).dispatchEvent('click');
	await isGone(page);
	await expect(title(page)).toBeFocused();
});

test('a person who goes on to another control before the answer to No stays there', async ({
	page,
	server
}) => {
	const { one } = await open(page, server);
	const slow = hold((route) => route.fulfill({ status: 204 }));
	server.machines.declineAnswer = slow.answer;
	await no(page).click();
	await expect.poll(() => server.machines.refusedReplacements).toEqual([one.id]);
	const search = list(page).getByLabel('Find a name or system');
	await search.focus();
	server.machines.decline(one.id);
	slow.release();
	await isGone(page);
	await expect(polite(page, KEPT)).toHaveCount(1);
	await expect(search).toBeFocused();
});

test('the question is there for an old Machine in a conflict, and Yes ends the conflict', async ({
	page,
	server
}) => {
	const { old } = await open(page, server);
	server.machines.all = server.machines.all.map((one) =>
		one.id === old.id ? inConflict(old) : one
	);
	await page.reload();
	const conflict = list(page).getByText('Two Agents use this identity', { exact: true });
	await expect(conflict).toHaveCount(1);
	await expectSeen(says(page, QUESTION));
	await expect(effects(page)).toHaveText(EFFECTS);
	await yes(page).click();
	await expect(page).toHaveURL(`/machines/${old.id}`);
	await expect(polite(page, CONTINUED)).toHaveCount(1);
	await expect(facts(page)).toContainText('6.14.0-37-generic');
	await expect(conflict).toHaveCount(0);
	await expect(detail(page).getByText(/Two Agents/)).toHaveCount(0);
});

for (const { name, button, sent } of answersOfAPerson) {
	test(`"${name}" needs no recent sign-in`, async ({ page, server }) => {
		server.session = { ...administrator, is_recent: false };
		await open(page, server);
		await button(page).click();
		await isGone(page);
		await expect(page.getByLabel('Password')).toHaveCount(0);
		expect(sent(server)).toBe(1);
	});

	for (const { cause, answer } of [
		{ cause: 'a database that is away', answer: answers.databaseDown },
		{ cause: 'no answer', answer: answers.networkError },
		{ cause: 'an empty answer of a proxy', answer: answers.emptyBadGateway }
	]) {
		test(`"${name}" without a useful answer (${cause}) gives an alert, and both buttons work again`, async ({
			page,
			server
		}) => {
			const { one } = await open(page, server);
			server.machines.continueAnswer = server.machines.declineAnswer = answer;
			await button(page).click();
			await expect(alert(page)).toHaveCount(1);
			await expectSeen(alert(page));
			// The page has its own sentence. The one of the server is not for a person.
			await expect(alert(page)).toHaveText(/[a-z][.!?]\s*$/);
			await expect(page.getByText('message-of-the-server')).toHaveCount(0);
			await expect(page).toHaveURL(`/machines/${one.id}`);
			for (const words of [CONTINUED, KEPT, CLOSED]) {
				await expect(polite(page, words)).toHaveCount(0);
			}
			await expectSeen(says(page, QUESTION));
			await expect(yes(page)).toBeEnabled();
			await expect(no(page)).toBeEnabled();
			// Also after the next list, a person with a keyboard is where they were.
			await letTimePass(page);
			await expect(button(page)).toBeFocused();
			// A screen reader says the sentence again only when the alert is a new element.
			const first = await alert(page).elementHandle();
			await button(page).click();
			await expect.poll(() => first?.evaluate((one) => one.isConnected)).toBe(false);
			await expect(alert(page)).toHaveCount(1);
			server.machines.continueAnswer = server.machines.declineAnswer = undefined;
			await button(page).click();
			await isGone(page);
			await expect(alert(page)).toHaveCount(0);
			expect(sent(server)).toBe(3);
		});
	}

	test(`a session that ended leads from "${name}" to the sign-in page`, async ({
		page,
		server
	}) => {
		await open(page, server);
		// Else the next question for the list finds it out.
		await stopAsking(page);
		server.session = undefined;
		await button(page).click();
		await expectSeen(page.getByText('Your session ended.', { exact: true }));
		expect(server.machines.all).toHaveLength(3);
	});

	test(`"${name}" that Infra refuses after a lost Role takes the buttons away`, async ({
		page,
		server
	}) => {
		await open(page, server);
		// Only the answer finds it out, because this person can still see the list.
		await stopAsking(page);
		server.machines.answer = server.machines.list;
		server.session = { ...administrator, roles: [] };
		await button(page).click();
		await expectSeen(says(page, ASK_SOMEBODY));
		await expect(yes(page).or(no(page))).toHaveCount(0);
		await expect(alert(page)).toHaveCount(0);
		await expectSeen(says(page, QUESTION));
		expect(sent(server)).toBe(1);
		expect(server.machines.all).toHaveLength(3);
	});

	test(`"${name}" is sent one time, also after a second click`, async ({ page, server }) => {
		await open(page, server);
		const slow = hold(answers.databaseDown);
		server.machines.continueAnswer = server.machines.declineAnswer = slow.answer;
		// With an event of its own, because the first click can change the words of the button.
		const both = detail(page).getByRole('button');
		const count = await both.count();
		await button(page).click();
		await expect.poll(() => sent(server)).toBe(1);
		for (let number = 0; number < count; number += 1) {
			const isMenu = (await both.nth(number).getAttribute('aria-haspopup')) !== null;
			if (!isMenu) await both.nth(number).dispatchEvent('click');
		}
		await expectSeen(says(page, QUESTION));
		slow.release();
		await expect(alert(page)).toHaveCount(1);
		const { continuations, refusedReplacements } = server.machines;
		expect(continuations.length + refusedReplacements.length).toBe(1);
	});

	test(`"${name}" ignores a key press that began somewhere else`, async ({ page, server }) => {
		await open(page, server);
		await title(page).evaluate((one) => (one as HTMLElement).focus());
		await page.keyboard.down('Enter');
		await button(page).focus();
		await page.keyboard.down('Enter');
		await page.keyboard.up('Enter');
		await expect(button(page)).toBeFocused();
		// A request that the page sent would be at the Server before this one.
		await page.evaluate(() => fetch('/api/v1/sessions/current').then(() => undefined));
		expect(sent(server)).toBe(0);
		await page.keyboard.press('Enter');
		await isGone(page);
		expect(sent(server)).toBe(1);
	});

	test(`a list from before the answer "${name}" does not bring the question back`, async ({
		page,
		server
	}) => {
		await open(page, server);
		const before = structuredClone(server.machines.all);
		const old = hold((route) => route.fulfill({ json: { machines: before } }));
		server.machines.answer = old.answer;
		const { asked } = server.machines;
		await expect.poll(() => server.machines.asked, { timeout: 10_000 }).toBe(asked + 1);
		server.machines.answer = undefined;
		await button(page).click();
		await isGone(page);
		// Else the next list repairs what the old one did.
		await stopAsking(page);
		const count = await rows(page).count();
		const answered = page.waitForResponse(/\/machines$/);
		old.release();
		await (await answered).finished();
		await page.clock.runFor(100);
		await isGone(page);
		await expect(rows(page)).toHaveCount(count);
		await expect(list(page).getByText(QUESTION)).toHaveCount(0);
	});
}

for (const { choice, line } of [
	{ choice: 'Revoke the Agent', line: /^This Agent was revoked on/ },
	{ choice: 'Remove the Machine', line: undefined }
]) {
	test(`"${choice}" and an answer never go out together`, async ({ page, server }) => {
		const { one } = await open(page, server);
		await detail(page).getByRole('button', { name: /^More/ }).click();
		await page.getByRole('menuitem', { name: choice }).click();
		const confirm = detail(page).getByRole('button', { name: /^(Confirm|Try again)$/ });
		const { machines } = server;
		const ends = () => [...machines.revocations, ...machines.removals];
		const decisions = () => [...machines.continuations, ...machines.refusedReplacements];

		const slowEnd = hold(answers.databaseDown);
		machines.revokeAnswer = machines.removeAnswer = slowEnd.answer;
		await confirm.click();
		await expect.poll(ends).toEqual([one.id]);
		for (const button of [yes(page), no(page)]) await button.dispatchEvent('click');
		slowEnd.release();
		await expect(alert(page)).toHaveCount(1);
		expect(decisions()).toEqual([]);

		const slowNo = hold(answers.databaseDown);
		machines.declineAnswer = slowNo.answer;
		await no(page).click();
		await expect.poll(decisions).toEqual([one.id]);
		// Its words change while something is on its way.
		await detail(page)
			.getByRole('button', { name: 'Cancel' })
			.locator('xpath=following-sibling::button')
			.dispatchEvent('click');
		// Without the confirmation, nothing would keep a second answer back.
		await detail(page).getByRole('button', { name: 'Cancel' }).dispatchEvent('click');
		await page.keyboard.press('Escape');
		slowNo.release();
		await expect(alert(page)).toHaveCount(2);
		expect(ends()).toEqual([one.id]);

		machines.revokeAnswer = machines.removeAnswer = undefined;
		await confirm.click();
		await isGone(page);
		if (line) await expect(detail(page).getByText(line)).toBeFocused();
		else await expect(page).toHaveURL('/machines');
		expect(ends()).toEqual([one.id, one.id]);
	});
}

test('Yes leads to the old record also when the new list does not come', async ({
	page,
	server
}) => {
	const { old } = await open(page, server);
	server.machines.answer = answers.databaseDown;
	await yes(page).click();
	await expect(page).toHaveURL(`/machines/${old.id}`);
	await expect(polite(page, CONTINUED)).toHaveCount(1);
	await expect(title(page)).toBeFocused();
	await expect(list(page).getByText('web-09', { exact: true })).toHaveCount(1);
	await expect(list(page).getByText(QUESTION)).toHaveCount(0);
});

test('a list without the new Machine that comes before the answer to Yes changes nothing', async ({
	page,
	server
}) => {
	const { old, one } = await open(page, server);
	const slow = hold((route) => route.fulfill({ status: 204 }));
	server.machines.continueAnswer = slow.answer;
	await yes(page).click();
	await expect.poll(() => server.machines.continuations.length).toBe(1);
	server.machines.continueRecord(one.id);
	// The page asks for the list and for the facts at once, and the Machine is in neither of the two answers.
	const gone = page.waitForResponse(/\/inventory$/);
	const listed = page.waitForResponse(/\/machines$/);
	await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
	expect((await gone).status()).toBe(404);
	await (await listed).finished();
	await expect(list(page).getByText('Removed', { exact: true })).toHaveCount(1);
	await expectSeen(says(page, QUESTION));
	await expect(page).toHaveURL(`/machines/${one.id}`);
	await expect(page.getByText('Infra did not find this.')).toHaveCount(0);
	await expect(polite(page, CLOSED)).toHaveCount(0);
	slow.release();
	await expect(page).toHaveURL(`/machines/${old.id}`);
	await expect(title(page)).toBeFocused();
	await expect(polite(page, CONTINUED)).toHaveCount(1);
});

test('a person who opens another Machine before the answer to Yes stays there', async ({
	page,
	server
}) => {
	const { old, one } = await open(page, server);
	const other = askedAbout(reportedAgo(machine('web-10'), 0), old);
	server.machines.all = [...server.machines.all, other];
	server.machines.reports.set(other.id, report());
	await page.reload();
	const slow = hold((route) => route.fulfill({ status: 204 }));
	server.machines.continueAnswer = slow.answer;
	await yes(page).click();
	await expect.poll(() => server.machines.continuations.length).toBe(1);
	await rows(page).filter({ hasText: 'web-10' }).click();
	await expect(title(page, 'web-10')).toBeVisible();
	await expectSeen(yes(page));
	const answered = page.waitForResponse(/\/replacement$/);
	slow.release();
	await (await answered).finished();
	await page.clock.runFor(100);
	await expect(page).toHaveURL(`/machines/${other.id}`);
	await expect(polite(page, CONTINUED)).toHaveCount(0);
	// The answer about the first one blocks no answer here.
	server.machines.continueAnswer = undefined;
	await no(page).click();
	await isGone(page);
	expect(server.machines.refusedReplacements).toEqual([other.id]);
	expect(server.machines.continuations.map(({ id }) => id)).toEqual([one.id]);
});

test('an answer that comes too late says that Infra does not ask any more', async ({
	page,
	server
}) => {
	const { one } = await open(page, server);
	// Else the next list says it before the click.
	await stopAsking(page);
	server.machines.decline(one.id);
	await yes(page).click();
	await isGone(page);
	await expect(polite(page, CLOSED)).toHaveCount(1);
	await expect(title(page)).toBeFocused();
	await expect(alert(page)).toHaveCount(0);
	await expect(page).toHaveURL(`/machines/${one.id}`);
	expect(server.machines.continuations).toHaveLength(1);
});

test('the question goes away when another person answers, and the focus stays on what is there', async ({
	page,
	server
}) => {
	const { old, one } = await open(page, server);
	const again = () => {
		server.machines.all = server.machines.all.map((machine) =>
			machine.id === one.id ? askedAbout(machine, old) : machine
		);
	};
	await no(page).focus();
	server.machines.decline(one.id);
	await letTimePass(page);
	await isGone(page);
	await expect(title(page)).toBeFocused();
	await expect(polite(page, CLOSED)).toHaveCount(1);

	again();
	await page.reload();
	await expectSeen(says(page, QUESTION));
	const search = list(page).getByLabel('Find a name or system');
	await search.focus();
	server.machines.decline(one.id);
	await letTimePass(page);
	await isGone(page);
	await expect(search).toBeFocused();
	await expect(polite(page, CLOSED)).toHaveCount(1);
});

for (const { name, button, sent } of answersOfAPerson) {
	test(`"${name}" for a Machine that somebody removed says that Infra did not find it`, async ({
		page,
		server
	}) => {
		const { one } = await open(page, server);
		await stopAsking(page);
		server.machines.remove(one.id);
		await button(page).click();
		await expectSeen(page.getByText('Infra did not find this.'));
		expect(sent(server)).toBe(1);
	});
}

test('a question before the first report has its answers too', async ({ page, server }) => {
	const { old, one } = await open(page, server);
	server.machines.reports.delete(one.id);
	server.machines.all = [
		...server.machines.all.slice(0, 2),
		{ ...askedAbout(machine('web-09'), old), id: one.id }
	];
	await page.reload();
	await expectSeen(says(page, QUESTION));
	await expectSeen(detail(page).getByText(/^There is no report yet\./));
	await yes(page).click();
	await expect(page).toHaveURL(`/machines/${old.id}`);
	// Infra counts from the join of the old record.
	await expectSeen(says(page, 'Not reporting. This Machine never sent a report.'));
	await expect(facts(page)).toHaveCount(0);
});
