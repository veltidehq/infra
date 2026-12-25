<script lang="ts">
	import { untrack } from 'svelte';
	import type { ServerStatus } from '#lib/server-status.svelte.js';
	import { text, timeInWords } from '#lib/text.js';
	import { Button } from '#lib/ui/button/index.js';
	import Icon from './Icon.svelte';
	import { DETAIL_TITLE, PAGE_TITLE, focusTitle } from './titles.js';

	let { server }: { server: ServerStatus } = $props();
	let failedTries = $state(0);
	let isTrying = $state(false);
	let band = $state<HTMLElement>();

	// Before the band goes away, because the focus would go away with its button.
	$effect.pre(() => {
		if (server.cause || !untrack(() => band)?.contains(document.activeElement)) return;
		focusTitle(DETAIL_TITLE, PAGE_TITLE);
	});

	async function tryAgain() {
		isTrying = true;
		await server.ask();
		isTrying = false;
		if (server.cause) failedTries += 1;
	}
</script>

{#if server.cause}
	<div
		bind:this={band}
		class="flex flex-wrap items-center gap-x-6 gap-y-3 bg-clay-wash px-list-gutter py-[18px]"
	>
		<!-- A new element makes a screen reader say the sentence again after a try that failed. -->
		{#key failedTries}
			<div role="alert" class="flex min-w-0 flex-1 basis-60 gap-3.5">
				<Icon name="unplugged" class="mt-0.5 size-5 text-clay" />
				<p>
					<strong class="font-semibold">{text.server[server.cause]}</strong>
					{#if server.answeredAt}
						<span class="text-text-2">
							{text.server.dataFrom(timeInWords(server.answeredAt, server.checkedAt))}
						</span>
					{/if}
				</p>
			</div>
		{/key}
		<Button variant="secondary" onclick={tryAgain}>
			{isTrying ? text.server.trying : text.server.tryAgain}
		</Button>
	</div>
{/if}
