// Playwright settings for the browser tests on the built interface.
import { defineConfig } from '@playwright/test';

export default defineConfig({
	testDir: 'src',
	testMatch: '**/*.browser.ts',
	forbidOnly: true,
	use: { locale: 'en-GB', timezoneId: 'Europe/London', viewport: { width: 1440, height: 900 } }
});
