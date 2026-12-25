// Playwright settings for the end-to-end tests against a deployment (`mise run e2e`, and `ci:e2e` in the cluster).
import { defineConfig } from '@playwright/test';

export default defineConfig({
	testDir: 'e2e',
	forbidOnly: true,
	use: { baseURL: process.env.INFRA_E2E_URL ?? 'http://127.0.0.1:8082', locale: 'en-GB' }
});
