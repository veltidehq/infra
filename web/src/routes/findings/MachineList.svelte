<!-- The Machines with their number of Findings. A row opens the tab Findings of its Machine. -->
<script lang="ts">
	import type { FindingsByMachine } from '#lib/api/client.js';
	import { browseWords, systemInWords } from '#lib/finding-words.js';
	import ListRow from '#lib/shell/ListRow.svelte';

	type Rows = FindingsByMachine['rows'];
	let { rows, newest }: { rows: Rows; newest: Rows } = $props();
	const newestRows = $derived(new Map(newest.map((row) => [row.id, row])));

	function secondLine({ system, release, attention_count }: Rows[number]): string {
		const parts = [
			system !== null && release !== null ? systemInWords(system, release) : '',
			attention_count ? browseWords.attention(attention_count) : ''
		];
		return parts.filter(Boolean).join(' · ');
	}
</script>

<!-- Safari takes the list role from a list without markers, and a screen reader then names no list. -->
<ul role="list" aria-label={browseWords.by.machine}>
	{#each rows as old (old.id)}
		{const row = $derived(newestRows.get(old.id) ?? old)}
		<li>
			<ListRow
				path={`machines/${row.id}/findings`}
				title={row.name}
				count={browseWords.findings(row.finding_count)}
				secondLine={secondLine(row)}
				isSelected={false}
			/>
		</li>
	{/each}
</ul>
