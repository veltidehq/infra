<!-- How many open Findings are exploited and have each severity, and how many the Main List leaves out. -->
<script lang="ts">
	import type { FindingSummary } from '#lib/api/finding-summary.js';
	import { browseWords } from '#lib/finding-words.js';
	import { homeWords } from '#lib/home-words.js';
	import ExploitedText from '#lib/shell/ExploitedText.svelte';
	import Severity from '#lib/shell/Severity.svelte';
	import { lists } from './links';
	import NumberLink from './NumberLink.svelte';
	import NumberRow from './NumberRow.svelte';

	let { numbers }: { numbers: FindingSummary } = $props();
	const words = homeWords.findings;
	const accepted = $derived(words.accepted(numbers.accepted_count));
</script>

<section class="px-list-gutter not-first:mt-9">
	<div class="flex flex-wrap items-baseline gap-x-4 gap-y-1 pb-3">
		<h2 id="open-findings" class="text-group-heading">{words.title}</h2>
		<NumberLink link={lists.mainList} words={browseWords.findings(numbers.counts.findings)} />
	</div>
	<!-- Safari takes the list role from a list without markers, and a screen reader then names no list. -->
	<ul role="list" aria-labelledby="open-findings">
		<li>
			<NumberRow link={lists.exploited} count={browseWords.findings(numbers.exploited_count)}>
				<ExploitedText />
			</NumberRow>
		</li>
		{#each numbers.severities as { severity, finding_count } (severity)}
			<li class="border-t border-rule">
				<NumberRow link={lists.withSeverity(severity)} count={browseWords.findings(finding_count)}>
					<Severity {severity} />
				</NumberRow>
			</li>
		{/each}
	</ul>
	<p class="mt-4 text-text-2">
		{#if numbers.accepted_count}
			<NumberLink link={lists.accepted} words={accepted[0]} />{accepted[1]}
		{:else}
			{words.noneAccepted}
		{/if}
	</p>
</section>
