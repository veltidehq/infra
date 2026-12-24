import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import { defineConfig } from 'vite';

export default defineConfig({
	plugins: [
		sveltekit({
			// The server sends this one page for each client route.
			adapter: adapter({ fallback: 'index.html' }),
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
