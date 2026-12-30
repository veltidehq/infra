<!-- The frame of a tab: the age of what it shows, and the skeleton or the failure before the first answer. -->
<script lang="ts" generics="T">
	import type { Snippet } from 'svelte';
	import { findingWords as words } from '#lib/finding-words.js';
	import StaleText from '#lib/shell/StaleText.svelte';
	import { agoInWords, text } from '#lib/text.js';
	import { Button } from '#lib/ui/button/index.js';
	import type { MachineAnswer } from './machine-answer.svelte.js';

	interface Props {
		answer: MachineAnswer<T>;
		failed: string;
		/** While the first match runs. */
		waiting: string;
		/** Only after an evaluation of the Machine. */
		children: Snippet<[T]>;
	}
	let { answer, failed, waiting, children }: Props = $props();

	const machine = $derived(answer.machine);
	const stale = $derived.by(() => {
		if (!machine || machine.is_reporting) return undefined;
		const { seconds_since_report: seconds } = machine;
		return seconds === null ? text.machine.neverReported : text.machine.stale(agoInWords(seconds));
	});
	const isWaiting = $derived(machine?.assessment.state === 'waiting');
	/** In a conflict, Infra takes no first report. */
	const noReport = $derived(
		machine?.is_reporting && machine.conflict_since === null ? text.machine.noReport : undefined
	);
</script>

<div bind:this={answer.box} aria-busy={answer.isAsking && !answer.latest}>
	{#if stale}
		<p class="mt-5 max-w-[58ch]"><StaleText words={stale} /></p>
	{/if}
	{#if machine && isWaiting}
		{#if machine.last_reported_at === null}
			{#if noReport}<p class="mt-5 max-w-[58ch] text-text-2">{noReport}</p>{/if}
		{:else}
			<p class="mt-5 max-w-[58ch] text-text-2">{waiting}</p>
		{/if}
	{:else if machine && answer.latest !== undefined}
		{@render children(answer.latest)}
	{:else if answer.failures}
		<div
			class="mt-5 flex flex-wrap items-center gap-x-6 gap-y-3 bg-clay-wash px-list-gutter py-[18px]"
		>
			<!-- A new element makes a screen reader say the sentence again after a try that failed. -->
			{#key answer.failures}
				<p role="alert" class="min-w-0 flex-1 basis-40">{failed}</p>
			{/key}
			<Button variant="secondary" onclick={answer.ask} aria-disabled={answer.isAsking}>
				{answer.isAsking ? words.trying : words.tryAgain}
			</Button>
		</div>
	{:else}
		<div aria-hidden="true" class="mt-8">
			{#each { length: 5 }, row (row)}
				<div class="border-t border-rule py-row-y-wide">
					<div class="h-5 w-64 max-w-full rounded-sm bg-chip"></div>
					<div class="mt-1.5 h-4 w-80 max-w-full rounded-sm bg-chip"></div>
				</div>
			{/each}
		</div>
	{/if}
</div>
