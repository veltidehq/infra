<!-- The band that says that the server or the database does not answer. -->
<script lang="ts">
	import { untrack } from 'svelte';
	import type { ServerStatus } from '#lib/server-status.svelte.js';
	import type { SessionStatus } from '#lib/session.svelte.js';
	import { text, timeInWords } from '#lib/text.js';
	import { Button } from '#lib/ui/button/index.js';
	import Icon from './Icon.svelte';
	import { DETAIL_TITLE, PAGE_TITLE, focusTitle } from './titles.js';

	let { server, session }: { server: ServerStatus; session: SessionStatus } = $props();
	// Nothing asks for the session in the background, so its cause stays until Try again or a page change.
	const findCause = () => server.cause ?? session.cause;
	const cause = $derived(findCause());
	let failedTries = $state(0);
	let isTrying = $state(false);
	let band = $state<HTMLElement>();

	// Before the band goes away, because the focus would go away with its button.
	$effect.pre(() => {
		if (cause || !untrack(() => band)?.contains(document.activeElement)) return;
		focusTitle(DETAIL_TITLE, PAGE_TITLE);
	});

	// NOTE: the sign-in page can take the place of this band, and then `cause` does not change any more.
	async function tryAgain() {
		isTrying = true;
		await server.ask();
		if (!server.cause) await session.ask();
		isTrying = false;
		if (findCause()) failedTries += 1;
	}
</script>

{#if cause}
	<div
		bind:this={band}
		class="flex flex-wrap items-center gap-x-6 gap-y-3 bg-clay-wash px-list-gutter py-[18px]"
	>
		<!-- A new element makes a screen reader say the sentence again after a try that failed. -->
		{#key failedTries}
			<div role="alert" class="flex min-w-0 flex-1 basis-60 gap-3.5">
				<Icon name="unplugged" class="mt-0.5 size-5 text-clay" />
				<p>
					<strong class="font-semibold">{text.server[cause]}</strong>
					{#if server.cause && server.answeredAt}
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
