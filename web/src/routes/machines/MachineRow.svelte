<!-- The row of one Machine, with its last report, its end, its conflict, the question about it or the end of its release. -->
<script lang="ts">
	import type { Machine } from '#lib/api/client.js';
	import ListRow from '#lib/shell/ListRow.svelte';
	import QuestionText from '#lib/shell/QuestionText.svelte';
	import StaleText from '#lib/shell/StaleText.svelte';
	import TroubleText from '#lib/shell/TroubleText.svelte';
	import { agoInWords, dayAndTimeInWords, momentInWords, text } from '#lib/text.js';

	interface Props {
		machine: Machine;
		/** Somebody removed it, and the person did not update the list yet. */
		isRemoved: boolean;
		/** The older Machine that this one possibly is, while Infra asks a person. */
		olderName: string | undefined;
		/** The filter, which stays when the row opens. */
		query: string;
		isSelected: boolean;
	}
	let { machine, isRemoved, olderName, query, isSelected }: Props = $props();
	const words = text.machines;
	const ago = $derived(
		machine.seconds_since_report === null ? undefined : agoInWords(machine.seconds_since_report)
	);
</script>

{#snippet secondLine()}
	<!-- Each row has room for the longest words from the start, because these words change while the person reads. -->
	<span
		data-room={words.neverReported}
		class="grid before:invisible before:col-start-1 before:row-start-1 before:pl-[19px] before:text-meta before:leading-[calc(var(--text-second-line)*var(--text-second-line--line-height))] before:content-[attr(data-room)]"
	>
		<span class="col-start-1 row-start-1 min-w-0">{@render state()}</span>
	</span>
{/snippet}

{#snippet state()}
	{#if isRemoved}
		<StaleText words={words.isRemoved} />
	{:else if machine.revoked_at !== null}
		<StaleText words={words.revokedOn(dayAndTimeInWords(machine.revoked_at).day)} />
	{:else if machine.conflict_since !== null}
		<TroubleText words={words.inConflict} />
	{:else if olderName !== undefined}
		<QuestionText words={words.isTheNew(olderName)} isCut />
	{:else if !machine.is_reporting}
		<StaleText words={ago ? words.notReporting(ago) : words.neverReported} />
	{:else if ago && machine.assessment.is_release_ended}
		<StaleText words={words.releaseEnded(ago)} />
	{:else if ago}
		{words.lastReport(ago)}
	{:else}
		{words.joinedOn}
		<!-- HTML permits three digits after the second, and the API gives six. -->
		<time datetime={new Date(machine.joined_at).toISOString()}>
			{momentInWords(machine.joined_at)}
		</time>
	{/if}
{/snippet}

<ListRow path={`machines/${machine.id}`} {query} title={machine.name} {secondLine} {isSelected} />
