// Build of the static interface, with its content security policy, and the settings of Vitest.
import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vitest/config';

export default defineConfig({
	// Without this, a test that reads a CSS file gets an empty text.
	test: { css: true, include: ['src/**/*.test.ts'] },
	plugins: [
		tailwindcss(),
		sveltekit({
			// The server sends this one page for each client route.
			adapter: adapter({ fallback: 'index.html' }),
			// One file has all pages, so a page change works while the server cannot be reached.
			output: { bundleStrategy: 'single' },
			// An install works without internet access, so the page may load nothing from another address.
			csp: {
				mode: 'hash',
				directives: {
					'default-src': ['self'],
					// Only the inline style of SvelteKit's route announcer; a test fails when an update changes it.
					'style-src-attr': [
						'unsafe-hashes',
						'sha256-S8qMpvofolR8Mpjy4kQvEm7m1q8clzU4dfDH0AmvZjo='
					],
					'object-src': ['none'],
					'base-uri': ['none'],
					'form-action': ['self']
				}
			}
		})
	]
});
