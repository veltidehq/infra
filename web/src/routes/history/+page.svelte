<!-- History: who changed what. The page of entries is in the address. -->
<script lang="ts">
	import { page } from '$app/state';
	import Columns from '#lib/shell/Columns.svelte';
	import { text } from '#lib/text.js';
	import Entries from './Entries.svelte';

	const { title, summary, detailTitle, detail } = text.history;
	const cursor = $derived(page.url.searchParams.get('cursor'));
</script>

<Columns {title} {summary} {detailTitle} hasClosedRows listWidth="lg:w-list-history">
	{#snippet list()}
		<!-- A new element for each page, so that an answer for the page before cannot replace it. -->
		{#key cursor}
			<Entries {cursor} />
		{/key}
	{/snippet}
	{#each detail as paragraph (paragraph)}
		<p class="mt-2.5 max-w-[58ch] text-text-2">{paragraph}</p>
	{/each}
</Columns>
