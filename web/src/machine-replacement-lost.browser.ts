// Browser tests: a Yes to "Is this the new web-09?" that Infra saved, or not, and whose answer got lost.
import type { Page } from '@playwright/test';
import { type Server, answers, expect, expectSeen, test } from './built-interface';
import { refuse } from './join-proofs';
import { letTimePass } from './machines';
import {
	CONTINUED,
	QUESTION,
	alert,
	facts,
	open,
	polite,
	says,
	title,
	yes
} from './replacement-question';
import { refusals } from './server-answers';

/** Infra saves this Yes, and the page gets no useful answer. */
async function loseYes(page: Page, server: Server, id: string) {
	server.machines.continueAnswer = (route) => {
		server.machines.continueRecord(id);
		return answers.emptyBadGateway(route);
	};
	await yes(page).click();
	await expect(alert(page)).toHaveCount(1);
}

const factsFirst = async (page: Page, server: Server) => {
	server.machines.answer = answers.databaseDown;
	const gone = page.waitForResponse(/\/inventory$/);
	// The page asks for the facts again after a minute.
	await page.clock.fastForward(61_000);
	expect((await gone).status()).toBe(404);
	await expectSeen(says(page, QUESTION));
	server.machines.answer = undefined;
	await letTimePass(page);
};

for (const { first, ask } of [
	{ first: 'the list says', ask: (page: Page) => letTimePass(page) },
	{ first: 'the facts say', ask: factsFirst }
]) {
	test(`a Yes whose answer got lost leads to the old record, also when ${first} it first`, async ({
		page,
		server
	}) => {
		const { old, one } = await open(page, server);
		await loseYes(page, server, one.id);
		server.machines.continueAnswer = undefined;
		await ask(page, server);
		await expect(page).toHaveURL(`/machines/${old.id}`);
		await expect(title(page)).toBeFocused();
		await expect(polite(page, CONTINUED)).toHaveCount(1);
		await expect(facts(page)).toContainText('6.14.0-37-generic');
		await expect(page.getByText('Infra did not find this.')).toHaveCount(0);
		const body = { machine_id: old.id };
		expect(server.machines.continuations).toEqual([
			{ id: one.id, body },
			{ id: one.id, body }
		]);
	});
}

test('a Yes that gets lost two times waits for the person', async ({ page, server }) => {
	const { old, one } = await open(page, server);
	await loseYes(page, server, one.id);
	await letTimePass(page);
	await letTimePass(page);
	expect(server.machines.continuations).toHaveLength(2);
	await expectSeen(says(page, QUESTION));
	await expect(page.getByText('Infra did not find this.')).toHaveCount(0);
	server.machines.continueAnswer = undefined;
	await yes(page).click();
	await expect(page).toHaveURL(`/machines/${old.id}`);
	await expect(polite(page, CONTINUED)).toHaveCount(1);
});

test('a lost Yes for a Machine that somebody removed says that Infra did not find it', async ({
	page,
	server
}) => {
	const { one } = await open(page, server);
	server.machines.continueAnswer = answers.emptyBadGateway;
	await yes(page).click();
	await expect(alert(page)).toHaveCount(1);
	server.machines.continueAnswer = undefined;
	server.machines.remove(one.id);
	await letTimePass(page);
	await expectSeen(page.getByText('Infra did not find this.'));
	expect(server.machines.continuations).toHaveLength(2);
});

test('a refused Yes is no lost one, so the page does not send it again', async ({
	page,
	server
}) => {
	const { one } = await open(page, server);
	server.machines.continueAnswer = refuse(refusals.forbidden);
	await yes(page).click();
	await expect(alert(page)).toHaveCount(1);
	server.machines.remove(one.id);
	await letTimePass(page);
	await expectSeen(page.getByText('Infra did not find this.'));
	expect(server.machines.continuations).toHaveLength(1);
});
