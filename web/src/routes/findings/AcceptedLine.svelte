<!-- How many Findings with an accepted risk the list leaves out. Always there, so that nobody has to guess. -->
<script lang="ts">
	import { resolve } from '$app/paths';
	import type { Path } from '$app/types';
	import { riskWords } from '#lib/risk-words.js';
	import { type Filter, acceptedOf, queryOf } from './filter';

	interface Props {
		count: number;
		/** The filter that made the list. */
		filter: Filter;
		/** The address of the list, or of the open CVE. */
		path: Path;
	}
	let { count, filter, path }: Props = $props();
	const words = riskWords.list;
</script>

<p class="mt-6 flex flex-wrap items-center gap-x-3 gap-y-1 px-list-gutter text-text-2">
	{words.leftOut(count)}
	{#if count}
		<a
			href="{resolve(path)}?{queryOf(acceptedOf(filter))}"
			class="inline-flex min-h-6 items-center rounded-sm font-medium text-forest-ink underline underline-offset-3"
		>
			{words.show}
		</a>
	{/if}
</p>
