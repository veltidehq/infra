<!-- The row of one Machine, with the most important of its conditions, or its last report. -->
<script lang="ts">
	import type { Machine } from '#lib/api/client.js';
	import ListRow from '#lib/shell/ListRow.svelte';
	import QuestionText from '#lib/shell/QuestionText.svelte';
	import StaleText from '#lib/shell/StaleText.svelte';
	import TroubleText from '#lib/shell/TroubleText.svelte';
	import { homeWords } from '#lib/home-words.js';
	import { restartInWords } from '#lib/restart-words.js';
	import { agoInWords, dayAndTimeInWords, momentInWords, text, timeInWords } from '#lib/text.js';

	import { groupOf, unknownOf } from './rows';

	interface Props {
		machine: Machine;
		/** Somebody removed it, and the person did not update the list yet. */
		isRemoved: boolean;
		/** The older Machine that this one possibly is, while Infra asks a person. */
		olderName: string | undefined;
		/** The filter, which stays when the row opens. */
		query: string;
		isSelected: boolean;
		/** Home opens the Machine beside its own list, and says since when something is wrong. */
		isOnHome?: boolean;
	}
	let { machine, isRemoved, olderName, query, isSelected, isOnHome = false }: Props = $props();
	const since = (time: string) => timeInWords(Date.parse(time), Date.now());
	const words = text.machines;
	const ago = $derived(
		machine.seconds_since_report === null ? undefined : agoInWords(machine.seconds_since_report)
	);
	/** Only a Machine in Not assessed says it, because each other group already says something else. */
	const unknown = $derived(groupOf(machine) === 'notAssessed' ? unknownOf(machine) : undefined);
	/** What a Machine that reports says in one line. */
	const condition = $derived.by(() => {
		const { restart } = machine.assessment;
		if (restart) return restartInWords(restart);
		if (!ago) return undefined;
		return unknown ? `${words.unknown[unknown]}. ${words.lastReport(ago)}` : words.lastReport(ago);
	});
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
		<TroubleText
			words={isOnHome
				? homeWords.check.since(words.inConflict, since(machine.conflict_since))
				: words.inConflict}
		/>
	{:else if olderName !== undefined}
		{#if isOnHome}
			<QuestionText
				words={homeWords.check.joined(words.isTheNew(olderName), since(machine.joined_at))}
			/>
		{:else}
			<QuestionText words={words.isTheNew(olderName)} isCut />
		{/if}
	{:else if !machine.is_reporting}
		<StaleText words={ago ? words.notReporting(ago) : words.neverReported} />
	{:else if condition && machine.assessment.is_release_ended}
		<StaleText words={`${words.releaseEnded}. ${condition}`} isCut />
	{:else if condition}
		<span class="block truncate">{condition}</span>
	{:else}
		{words.joinedOn}
		<!-- HTML permits three digits after the second, and the API gives six. -->
		<time datetime={new Date(machine.joined_at).toISOString()}>
			{momentInWords(machine.joined_at)}
		</time>
	{/if}
{/snippet}

<ListRow
	path={isOnHome ? '' : `machines/${machine.id}`}
	query={isOnHome ? `${new URLSearchParams({ machine: machine.id })}` : query}
	title={machine.name}
	{secondLine}
	{isSelected}
/>
