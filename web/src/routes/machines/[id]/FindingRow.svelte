<!-- One Finding: its ID and its severity, and on the tab Findings also its package, its fix and its state. -->
<script lang="ts">
	import type { Finding } from '#lib/api/client.js';
	import { findingWords as words } from '#lib/finding-words.js';
	import { restartInWords, restartWords } from '#lib/restart-words.js';
	import ExploitedText from '#lib/shell/ExploitedText.svelte';
	import Severity from '#lib/shell/Severity.svelte';
	import StatusChip from '#lib/shell/StatusChip.svelte';
	import { shortDayInWords } from '#lib/text.js';

	interface Props {
		finding: Finding;
		/** The source package. Without it, the row is below something that already names the package. */
		source?: string;
	}
	let { finding, source }: Props = $props();
</script>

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
			{#if finding.restart}
				<StatusChip icon="restart" words={restartWords.state} />
				<span class="min-w-0">{restartInWords(finding.restart)}</span>
			{:else}
				<span>{words.fixes[finding.fix]}</span>
				<StatusChip icon="open" words={words.openSince(shortDayInWords(finding.open_since))} />
			{/if}
		{/if}
	</p>
	{#if source !== undefined}
		<p class="mt-1.5 text-meta text-text-2">
			{words.installed}
			{#each finding.packages as { name, version }, place (place)}
				{place ? ', ' : ''}{name} <span class="font-mono text-mono-small">{version}</span>{/each}
		</p>
		{#if finding.old_versions.length}
			<p class="mt-1.5 text-meta text-text-2">
				{restartWords.stillInUse}
				<span class="font-mono text-mono-small">{finding.old_versions.join(', ')}</span>
			</p>
		{/if}
	{/if}
</li>
