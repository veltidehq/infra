<!-- The Findings of a Machine in their groups. A package with more than 10 of them in one group is one row. -->
<script lang="ts">
	import { untrack } from 'svelte';
	import { type MachineFindings, getFindingPage, getMachineFindings } from '#lib/api/client.js';
	import { findingWords as words } from '#lib/finding-words.js';
	import { countInWords } from '#lib/report-words.js';
	import { riskWords } from '#lib/risk-words.js';
	import ExploitedText from '#lib/shell/ExploitedText.svelte';
	import Severity from '#lib/shell/Severity.svelte';
	import AnswerFrame from '../AnswerFrame.svelte';
	import FindingRow from '../FindingRow.svelte';
	import { MachineAnswer } from '../machine-answer.svelte.js';
	import ManyFindings from '../ManyFindings.svelte';
	import type { Choice } from './choice';

	interface Props {
		id: string;
		/** It never changes here. Another choice is another list. */
		choice: Choice;
		onanswer: (answer: MachineFindings) => void;
	}
	let { id, choice, onanswer }: Props = $props();
	/** `undefined` for the list of now. */
	const other = untrack(() => (choice === 'now' ? undefined : choice));
	const answer = untrack(() => new MachineAnswer(id, (id) => getMachineFindings(id, other)));
	const isAssessed = $derived(answer.machine?.assessment.state === 'assessed');
	const order = $derived(isAssessed ? words.findings.order : words.findings.earlier);
	const about = { ...words.findings.about, accepted: riskWords.machine.about };
	const noneOf = { ...words.findings.noneWith, accepted: riskWords.machine.none };
	const none = $derived.by(() => {
		if (other) return noneOf[other];
		// Else an empty list would look good by mistake.
		if (answer.latest?.accepted_count) return riskWords.machine.onlyAccepted;
		return isAssessed ? words.findings.none : words.findings.notAssessed;
	});
	const name = $derived(answer.machine?.name ?? '');
	$effect(() => {
		if (answer.latest) onanswer(answer.latest);
	});
</script>

<AnswerFrame {answer} failed={words.findings.failed} waiting={words.findings.waiting}>
	{#snippet children({ groups })}
		{#if groups.length}
			<p class="mt-5 max-w-[58ch] text-text-2">
				{other ? about[other] : order}
			</p>
			{#if !other && isAssessed && answer.machine?.assessment.update_count === null}
				<p class="mt-2 max-w-[58ch] text-text-2">{words.findings.unknownUpdates}</p>
			{/if}
			{#each groups as { group, count, packages } (group)}
				<section class="mt-9">
					<h3 id="group-of-{group}" class="flex flex-wrap items-center gap-x-2 text-group-heading">
						{#if group === 'exploited'}
							<ExploitedText isHeading />
						{:else}
							<Severity severity={group} isHeading />
						{/if}
						<span class="text-text-3">{countInWords(count)}</span>
					</h3>
					<!-- Safari takes the list role from a list without markers, and a screen reader then names no list. -->
					<ul role="list" aria-labelledby="group-of-{group}" class="mt-2">
						{#each packages as { source_package, count, fixes, findings } (source_package)}
							{#if findings}
								{#each findings as finding (finding.id)}
									<FindingRow {finding} source={source_package} machine={name} />
								{/each}
							{:else}
								<li class="border-t border-rule first:border-t-0">
									<!-- After a change, the pages from before do not fit together any more. -->
									{#key `${count} ${Object.values(fixes)}`}
										<ManyFindings
											title={`${source_package} · ${words.collapsed(count, fixes)}`}
											source={source_package}
											machine={name}
											ask={(cursor) => getFindingPage(id, source_package, group, cursor, other)}
										/>
									{/key}
								</li>
							{/if}
						{/each}
					</ul>
				</section>
			{/each}
		{:else}
			<p class="mt-5 max-w-[58ch] text-text-2">{none}</p>
		{/if}
	{/snippet}
</AnswerFrame>
