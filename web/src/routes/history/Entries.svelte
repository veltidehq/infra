<!-- One page of entries: its skeleton, its failure, and the links to the other pages. -->
<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { resolve } from '$app/paths';
	import { type HistoryPage, getHistoryPage } from '#lib/api/client.js';
	import { getSessionStatus } from '#lib/session.svelte.js';
	import { PAGE_TITLE, focusTitle } from '#lib/shell/titles.js';
	import { text } from '#lib/text.js';
	import { Button } from '#lib/ui/button/index.js';
	import EntryList from './EntryList.svelte';

	/** The ID of the last entry of the page before. `null` is the first page. */
	let { cursor }: { cursor: string | null } = $props();
	const session = getSessionStatus();
	const words = text.history;
	let data = $state.raw<HistoryPage>();
	let isLoading = $state(false);
	let failures = $state(0);
	let isAddressRefused = $state(false);
	let failure = $state<HTMLElement>();
	let isAlive = true;

	async function load() {
		if (isLoading) return;
		isLoading = true;
		const answer = await getHistoryPage(cursor);
		const refusal = answer && 'refusal' in answer ? answer.refusal : undefined;
		// The sign-in page then takes the place of this one.
		if (refusal === 'signed_out') await session.ask();
		if (!isAlive) return;
		isLoading = false;
		if (answer && 'data' in answer) {
			const hadFocus = failure?.contains(document.activeElement);
			data = answer.data;
			await tick();
			if (hadFocus) focusTitle(PAGE_TITLE);
		} else {
			isAddressRefused = refusal === 'invalid_request';
			failures += 1;
		}
	}

	onMount(() => {
		load();
		return () => (isAlive = false);
	});
</script>

{#snippet link(label: string, query = '')}
	<a
		href="{resolve('/history')}{query && `?${query}`}"
		class="inline-flex min-h-6 items-center rounded-sm font-medium text-forest-ink underline underline-offset-3"
	>
		{label}
	</a>
{/snippet}

<div aria-busy={isLoading} class="pb-9">
	{#if data}
		<EntryList entries={data.history_entries} />
		{#if cursor !== null || data.next_cursor !== null}
			<nav aria-label={words.pages} class="mt-6 flex flex-wrap gap-x-6 gap-y-3 px-list-gutter">
				{#if cursor !== null}
					{@render link(words.newest)}
				{/if}
				{#if data.next_cursor !== null}
					{@render link(words.older, `${new URLSearchParams({ cursor: data.next_cursor })}`)}
				{/if}
			</nav>
		{/if}
	{:else if failures}
		<div
			bind:this={failure}
			class="flex flex-wrap items-center gap-x-6 gap-y-3 bg-clay-wash px-list-gutter py-[18px]"
		>
			<!-- A new element makes a screen reader say the sentence again after a try that failed. -->
			{#key failures}
				<p role="alert" class="min-w-0 flex-1 basis-40">
					{isAddressRefused ? words.notReadable : words.failed}
				</p>
			{/key}
			{#if isAddressRefused}
				{@render link(words.newest)}
			{:else}
				<Button variant="secondary" onclick={load} aria-disabled={isLoading}>
					{isLoading ? words.trying : words.tryAgain}
				</Button>
			{/if}
		</div>
	{:else}
		<div aria-hidden="true" class="px-list-gutter">
			<div class="mb-3 h-5 w-36 rounded-sm bg-chip"></div>
			{#each { length: 6 }, row (row)}
				<div class="border-t border-rule py-row-y-wide">
					<div class="h-5 w-32 rounded-sm bg-chip"></div>
					<div class="mt-1.5 h-4 w-48 max-w-full rounded-sm bg-chip"></div>
				</div>
			{/each}
		</div>
	{/if}
</div>
