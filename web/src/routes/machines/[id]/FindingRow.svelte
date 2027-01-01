<!-- One Finding: its ID and its severity, and on the tab Findings also its package, its fix and its state. -->
<script lang="ts">
	import type { Finding } from '#lib/api/client.js';
	import { findingWords as words } from '#lib/finding-words.js';
	import { restartInWords, restartWords } from '#lib/restart-words.js';
	import { returnedInWords } from '#lib/risk-words.js';
	import ExploitedText from '#lib/shell/ExploitedText.svelte';
	import RiskText from '#lib/shell/RiskText.svelte';
	import Severity from '#lib/shell/Severity.svelte';
	import StatusChip from '#lib/shell/StatusChip.svelte';
	import { chipInWords, hasEnded, noteInWords, stateIcons } from '#lib/state-words.js';

	interface Props {
		finding: Finding;
		/** The source package. Without it, the row is below something that already names the package. */
		source?: string;
		/** The name of the Machine, for the reason why nothing confirms a fix. */
		machine?: string;
	}
	let { finding, source, machine = '' }: Props = $props();
	const note = $derived(noteInWords(finding, machine));
	const isNow = $derived(!hasEnded(finding.state));
</script>

{#snippet packages(label: string, all: Finding['packages'])}
	{#if all.length}
		<p class="mt-1.5 text-meta text-text-2">
			{label}
			{#each all as { name, version }, place (place)}
				{place ? ', ' : ''}{name} <span class="font-mono text-mono-small">{version}</span>{/each}
		</p>
	{/if}
{/snippet}

<!-- A show of more rows gives the focus to the first new one. -->
<li tabindex="-1" class="border-t border-rule py-row-y-wide first:border-t-0 wrap-anywhere">
	<p class="text-row-title">
		{#if source !== undefined}{source}{/if}
		<span class="font-normal text-text-3">{finding.id}</span>
	</p>
	<p class="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1.5 text-second-line text-text-2">
		<Severity severity={finding.severity} />
		{#if finding.score !== null}<span>{words.score(finding.score)}</span>{/if}
		{#if finding.is_exploited}<ExploitedText />{/if}
		{#if source !== undefined}
			{#if finding.fix && !finding.restart}<span>{words.fixes[finding.fix]}</span>{/if}
			<StatusChip icon={stateIcons[finding.state]} words={chipInWords(finding)} />
			{#if finding.restart}<span class="min-w-0">{restartInWords(finding.restart)}</span>{/if}
			{#if note}<span class="min-w-0">{note}</span>{/if}
		{/if}
		<!-- Also below an update, which closes the accepted ones too. -->
		{#if finding.accepted_risk}<RiskText risk={finding.accepted_risk} />{/if}
		{#if finding.returned_risk}
			<span class="min-w-0">{returnedInWords(finding.returned_risk)}</span>
		{/if}
	</p>
	{#if source !== undefined}
		{@render packages(isNow ? words.installed : words.vulnerable, finding.packages)}
		{@render packages(words.removedPackages, finding.removed_packages)}
		{#if finding.old_versions.length}
			<p class="mt-1.5 text-meta text-text-2">
				{restartWords.stillInUse}
				<span class="font-mono text-mono-small">{finding.old_versions.join(', ')}</span>
			</p>
		{/if}
	{/if}
</li>
