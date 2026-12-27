// Browser tests: the command that joins a Machine, from Create to Done, and that no place keeps it.
import type { BrowserContext, Page } from '@playwright/test';
import { countLimeButtons, expect, expectSeen, test } from './built-interface';
import { joinCommand, useServerClock } from './join-proofs';
import { machine } from './machines';

const SHOWN_NOW = 'Infra shows this proof only now. Copy the command before you go on.';
const USE =
	/^It works on several Machines until 17 March 2026, 09:1[23]\. Each one must reach the address at the end of the command\. Everybody who has the command can add a Machine, and a shell can keep it in its history\.$/;
const COPY_FAILED = /Select the (proof|command) and copy it/;

const sidebar = (page: Page) => page.getByRole('navigation', { name: 'Main' });
const detail = (page: Page) => page.locator('main');
const button = (page: Page, name: string) =>
	detail(page).getByRole('button', { name, exact: true });
const createProof = (page: Page) => button(page, 'Create a proof to join');
const addMachine = (page: Page) => page.getByRole('button', { name: 'Add a Machine', exact: true });
const endField = (page: Page) => detail(page).locator('input[type="datetime-local"]');
const codeBlock = (page: Page) => detail(page).locator('pre, code').first();
const said = (page: Page, sentence: string) => detail(page).getByText(sentence, { exact: true });
/** What a screen reader says without a move of the focus. */
const polite = (page: Page) => page.getByRole('status');

/** Creates a proof with the end date that the form proposes. */
async function showCommand(page: Page) {
	await expectSeen(createProof(page));
	await createProof(page).click();
	await button(page, 'Create').click();
	await codeBlock(page).scrollIntoViewIfNeeded();
	await expectSeen(codeBlock(page));
}

// NOTE: these compare in the test and give only yes or no, so that no message of a failure has a proof.
const isShown = async (page: Page, command: string) =>
	(await codeBlock(page).textContent())?.trim() === command;
const hasOneOf = (text: string, tokens: string[]) =>
	tokens.some((token) => text.includes(token.split('.').at(-1) ?? token));
/** The address, the name of the window, both storages, the state of the browser history and each cookie. */
async function keptText(page: Page, context: BrowserContext): Promise<string> {
	const inPage = await page.evaluate(() =>
		JSON.stringify([
			location.href,
			window.name,
			{ ...localStorage },
			{ ...sessionStorage },
			history.state
		])
	);
	return inPage + JSON.stringify(await context.cookies());
}

test.beforeEach(({ page }) => useServerClock(page));

test('Create shows the whole command, Copy copies it, and Done takes it away', async ({
	page,
	context,
	server
}) => {
	await context.grantPermissions(['clipboard-read', 'clipboard-write']);
	await page.goto('/machines');
	await showCommand(page);
	expect(server.joining.tokens).toHaveLength(1);
	const command = joinCommand(server.joining.tokens[0] ?? '');
	expect(await isShown(page, command), 'the code block has exactly the command').toBe(true);
	await expect(codeBlock(page)).toHaveCSS('font-family', /IBM Plex Mono/);
	await expectSeen(said(page, SHOWN_NOW));
	await expectSeen(detail(page).getByText(USE));
	// Infra has no Agent file, and this is where a person needs one.
	await expect(detail(page).locator('a, [download]')).toHaveCount(0);
	await expect(endField(page).or(createProof(page))).toHaveCount(0);
	// Done is the one lime button.
	expect(await countLimeButtons(page)).toBe(1);
	await expect(page.locator('body')).not.toBeFocused();

	await button(page, 'Copy').click();
	await expectSeen(button(page, 'Copied'));
	await expect(polite(page).filter({ hasText: 'Copied' }).first()).toBeAttached();
	const pasted = await page.evaluate(() => navigator.clipboard.readText());
	expect(pasted === command, 'the clipboard has exactly the command').toBe(true);

	await button(page, 'Done').click();
	await expect(codeBlock(page)).toHaveCount(0);
	expect(hasOneOf(await page.content(), server.joining.tokens), 'the page has it').toBe(false);
	// No Machine joined, so the steps are still open.
	await expectSeen(createProof(page));
	await expect(page.locator('body')).not.toBeFocused();
	expect(await countLimeButtons(page)).toBe(1);
});

test('with Machines, Done puts the focus back on Add a Machine', async ({ page, server }) => {
	server.machines.all = [machine('web-01')];
	await page.goto('/machines');
	await addMachine(page).click();
	await showCommand(page);
	expect(await countLimeButtons(page)).toBe(1);
	await button(page, 'Done').click();
	await expect(codeBlock(page).or(createProof(page))).toHaveCount(0);
	await expect(addMachine(page)).toBeFocused();
	expect(await countLimeButtons(page)).toBe(0);
	expect(hasOneOf(await page.content(), server.joining.tokens), 'the page has it').toBe(false);
});

test('when Copy fails, the whole command is selected', async ({ page, server }) => {
	await page.addInitScript(() => {
		const refuse = () => Promise.reject(new DOMException('refused', 'NotAllowedError'));
		Object.defineProperty(Clipboard.prototype, 'writeText', { value: refuse });
		Object.defineProperty(Clipboard.prototype, 'write', { value: refuse });
		// The old way to copy fails too.
		Object.defineProperty(document, 'execCommand', { value: () => false });
	});
	await page.goto('/machines');
	await showCommand(page);
	await button(page, 'Copy').click();
	await expectSeen(detail(page).getByText(COPY_FAILED));
	const command = joinCommand(server.joining.tokens[0] ?? '');
	const selected = await page.evaluate(() => getSelection()?.toString());
	expect(selected === command, 'exactly the command is selected').toBe(true);
});

test('Infra shows the command one time, and no address, storage, cookie or console has it', async ({
	page,
	context,
	server
}) => {
	const { tokens } = server.joining;
	const addresses: string[] = [];
	const messages: string[] = [];
	page.on('request', (request) => addresses.push(request.url()));
	page.on('console', (message) => messages.push(message.text()));
	const expectNoProof = async (when: string) => {
		await expectSeen(createProof(page));
		await expect(codeBlock(page)).toHaveCount(0);
		expect(hasOneOf(await page.content(), tokens), `the page has it ${when}`).toBe(false);
		expect(hasOneOf(await keptText(page, context), tokens), `kept ${when}`).toBe(false);
	};
	await page.goto('/machines');
	await showCommand(page);
	expect(tokens).toHaveLength(1);
	expect(hasOneOf(await page.content(), tokens), 'the page has the new proof').toBe(true);
	expect(hasOneOf(await keptText(page, context), tokens), 'kept with the command').toBe(false);

	// SvelteKit saves the state of a page when the person leaves it.
	await sidebar(page).getByRole('link', { name: 'History' }).click();
	await expect(page).toHaveURL('/history');
	expect(hasOneOf(await keptText(page, context), tokens), 'kept on another page').toBe(false);
	await page.goBack();
	await expectNoProof('after Back');

	await showCommand(page);
	await page.reload();
	await expectNoProof('after a reload');

	await showCommand(page);
	await button(page, 'Done').click();
	await expectNoProof('after Done');

	// The browser of the test keeps no page for Back, so this is only the event of a page that it keeps.
	await showCommand(page);
	await page.evaluate(() =>
		window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true }))
	);
	await expectNoProof('after pagehide');
	expect(tokens).toHaveLength(4);
	expect(hasOneOf(addresses.join(' '), tokens), 'an address has a proof').toBe(false);
	expect(hasOneOf(messages.join(' '), tokens), 'the console has a proof').toBe(false);
});

test('at 320px the command wraps, and nothing is cut off', async ({ page, server }) => {
	await page.setViewportSize({ width: 320, height: 640 });
	await page.goto('/machines');
	await showCommand(page);
	const command = joinCommand(server.joining.tokens[0] ?? '');
	expect(await isShown(page, command), 'the command is whole').toBe(true);
	const [lines, isCutOff] = await codeBlock(page).evaluate((block) => {
		const range = document.createRange();
		range.selectNodeContents(block);
		const tops = [...range.getClientRects()].map((line) => Math.round(line.top));
		const isCutOff =
			block.scrollWidth > block.clientWidth || block.scrollHeight > block.clientHeight;
		return [new Set(tops).size, isCutOff];
	});
	expect(lines).toBeGreaterThanOrEqual(3);
	expect(isCutOff).toBe(false);
	const block = await codeBlock(page).boundingBox();
	expect(block?.x).toBeGreaterThanOrEqual(0);
	expect((block?.x ?? 0) + (block?.width ?? Infinity)).toBeLessThanOrEqual(320);
	for (const name of ['Copy', 'Done']) {
		await button(page, name).scrollIntoViewIfNeeded();
		await expectSeen(button(page, name));
	}
	expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
});
