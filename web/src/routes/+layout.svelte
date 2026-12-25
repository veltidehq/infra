<script lang="ts">
	import '../app.css';
	import { afterNavigate } from '$app/navigation';
	import { ServerStatus } from '#lib/server-status.svelte.js';
	import ServerBand from '#lib/shell/ServerBand.svelte';
	import Sidebar from '#lib/shell/Sidebar.svelte';
	import { DETAIL_TITLE, PAGE_TITLE, focusTitle, isControlFocused } from '#lib/shell/titles.js';
	import { text } from '#lib/text.js';

	const ASK_EVERY_MS = 30_000;

	let { children } = $props();
	const server = new ServerStatus();
	const skipLinks = [
		{ target: '#list', label: text.skipToList },
		{ target: '#detail', label: text.skipToDetail }
	];

	function askWhenVisible() {
		if (document.visibilityState === 'visible') server.ask();
	}

	afterNavigate(({ type }) => {
		server.ask();
		// A row that opened still has the focus, unless a narrow window hides the list.
		if (type !== 'enter' && !isControlFocused()) focusTitle(PAGE_TITLE, DETAIL_TITLE);
	});
	$effect(() => {
		const timer = setInterval(askWhenVisible, ASK_EVERY_MS);
		return () => clearInterval(timer);
	});
</script>

<svelte:document onvisibilitychange={askWhenVisible} />

{#each skipLinks as { target, label } (target)}
	<a
		href={target}
		class="sr-only z-10 rounded-sm bg-canvas -outline-offset-4 focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:px-5 focus:py-3"
	>
		{label}
	</a>
{/each}
<div class="flex min-h-dvh">
	<Sidebar />
	<div class="flex min-w-0 flex-1 flex-col">
		<p role="status" class="sr-only">{server.hasReturned ? text.server.returned : ''}</p>
		<ServerBand {server} />
		{@render children()}
	</div>
</div>
