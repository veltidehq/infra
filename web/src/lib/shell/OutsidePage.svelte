<!-- The frame of a page without the sidebar, for a person without a session. -->
<script lang="ts">
	import type { Snippet } from 'svelte';
	import { text } from '#lib/text.js';
	import { PAGE_TITLE } from './titles.js';
	import Wordmark from './Wordmark.svelte';

	let { title, children }: { title: string; children: Snippet } = $props();
</script>

<svelte:head>
	<title>{text.documentTitle(title)}</title>
</svelte:head>

<div class="flex min-h-dvh flex-col">
	<header class="flex items-center gap-[11px] bg-ink px-list-gutter py-5">
		<Wordmark />
	</header>
	<main aria-labelledby={PAGE_TITLE} class="w-full max-w-[66ch] px-list-gutter py-9">
		<h1 id={PAGE_TITLE} tabindex="-1" class="text-page-title">{title}</h1>
		{@render children()}
	</main>
</div>
