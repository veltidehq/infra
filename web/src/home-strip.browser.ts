// Browser tests: how new the facts on Home are: the age of the data, how many Machines report, and the silent ones.
import type { Page } from '@playwright/test';
import { administrator, expect, expectSeen, test } from './built-interface';
import { type Machine, machine, reportedAgo, revoked } from './machines';
import { plantHome } from './pretend-home';
import { DAY, activeSince } from './vulnerability-data';

const strip = (page: Page) => page.getByRole('region', { name: 'Age of these facts' });
const facts = (page: Page) => strip(page).getByRole('listitem');
const numberOf = (page: Page, state: string) =>
	page
		.locator('main')
		.getByRole('list', { name: 'Machines' })
		.getByRole('link', { name: new RegExp(`^${state} `) });
const silent = (name: string): Machine => reportedAgo(machine(name), 5);
const good = (name: string): Machine => reportedAgo(machine(name), 1);

async function colourOf(page: Page, role: string) {
	return page.evaluate((role) => {
		const probe = document.body.appendChild(document.createElement('i'));
		probe.style.color = `var(--${role})`;
		const { color } = getComputedStyle(probe);
		probe.remove();
		return color;
	}, role);
}

test('the strip has the age of the data, how many report, and each silent Machine', async ({
	page,
	server
}) => {
	const never = { ...machine('new-01'), is_reporting: false };
	plantHome(server, [good('web-01'), silent('edge-07'), revoked(good('old-01')), never]);
	server.data.state.active = activeSince(9 * 3600);
	await page.goto('/');
	await expect(facts(page)).toHaveText([
		'Vulnerability Data 9 h old',
		'1 of 4 Machines reports',
		'edge-07 silent for 5 h',
		'old-01: Agent revoked on 10 March 2026',
		'new-01: no report since it joined',
		'Data settings'
	]);
	const amber = await colourOf(page, 'amber');
	await expect(strip(page).getByText('edge-07 silent for 5 h')).toHaveCSS('color', amber);
	await expect(strip(page).getByText('Vulnerability Data 9 h old')).not.toHaveCSS('color', amber);
	// Both add up to the total.
	await expect(numberOf(page, 'Reporting')).toHaveText(/1 Machine$/);
	await expect(numberOf(page, 'Not reporting')).toHaveText(/3 Machines$/);
	await strip(page).getByRole('link', { name: 'edge-07 silent for 5 h' }).click();
	await expect(page).toHaveURL(/\/\?machine=/);
	await expectSeen(page.locator('main').getByRole('heading', { level: 2, name: 'edge-07' }));
});

test('more than three silent Machines are a number, which opens their list', async ({
	page,
	server
}) => {
	plantHome(server, [good('web-01'), ...['a', 'b', 'c', 'd'].map(silent)]);
	await page.goto('/');
	await expectSeen(strip(page).getByText('4 Machines silent'));
	await expect(strip(page)).not.toContainText('silent for');
	await strip(page).getByRole('link', { name: '4 Machines silent' }).click();
	await expect(page).toHaveURL('/machines?state=not-reporting');
	await expect(page.locator('section#list').getByRole('listitem')).toHaveCount(4);
});

test('old data is amber in the strip and has its effect below the summary', async ({
	page,
	server
}) => {
	plantHome(server, [good('web-01')]);
	server.data.state.active = activeSince(9 * DAY);
	await page.goto('/');
	const age = strip(page).getByText('Vulnerability Data 9 days old');
	await expect(age).toHaveCSS('color', await colourOf(page, 'amber'));
	const effect = page
		.locator('section#list')
		.getByText('The data is 9 days old. Newer vulnerabilities are missing here.');
	await expectSeen(effect);
});

test('only a person who can manage the settings has their link', async ({ page, server }) => {
	plantHome(server, [good('web-01')]);
	await page.goto('/');
	await strip(page).getByRole('link', { name: 'Data settings' }).click();
	await expect(page).toHaveURL('/settings/vulnerability-data');
	server.session = { ...administrator, roles: ['viewer' as 'administrator'] };
	await page.goto('/');
	await expectSeen(strip(page).getByText('1 of 1 Machine reports'));
	await expect(strip(page).getByRole('link', { name: 'Data settings' })).toHaveCount(0);
});
