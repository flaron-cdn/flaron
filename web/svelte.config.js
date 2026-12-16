import adapter from '@sveltejs/adapter-static';
import { vitePreprocess } from '@sveltejs/vite-plugin-svelte';

/** @type {import('@sveltejs/kit').Config} */
const config = {
	preprocess: vitePreprocess(),
	kit: {
		adapter: adapter({
			pages: '../internal/admin/dist',
			assets: '../internal/admin/dist',
			fallback: 'index.html',
			precompress: false,
			strict: false
		}),
		appDir: '_app'
	}
};

export default config;
