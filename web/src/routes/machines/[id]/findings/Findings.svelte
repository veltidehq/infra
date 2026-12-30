<!-- The Findings of a Machine in their groups. A package with more than 10 of them in one group is one row. -->
<script lang="ts">
	import { getFindingPage, getMachineFindings } from '#lib/api/client.js';
	import { findingWords as words } from '#lib/finding-words.js';
	import { countInWords } from '#lib/report-words.js';
	import ExploitedText from '#lib/shell/ExploitedText.svelte';
	import Severity from '#lib/shell/Severity.svelte';
	import AnswerFrame from '../AnswerFrame.svelte';
	import FindingRow from '../FindingRow.svelte';
	import { MachineAnswer } from '../machine-answer.svelte.js';
	import ManyFindings from '../ManyFindings.svelte';

	let { id }: { id: string } = $props();
	// svelte-ignore state_referenced_locally
	const answer = new MachineAnswer(id, getMachineFindings);
	const isAssessed = $derived(answer.machine?.assessment.state === 'assessed');
</script>

<AnswerFrame {answer} failed={words.findings.failed} waiting={words.findings.waiting}>
	{#snippet children({ groups })}
		{#if groups.length}
			<p class="mt-5 max-w-[58ch] text-text-2">
				{isAssessed ? words.findings.order : words.findings.earlier}
			</p>
			{#if isAssessed && answer.machine?.assessment.update_count === null}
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
									<FindingRow {finding} source={source_package} />
								{/each}
							{:else}
								<li class="border-t border-rule first:border-t-0">
									<!-- After a change, the pages from before do not fit together any more. -->
									{#key `${count} ${Object.values(fixes)}`}
										<ManyFindings
											title={`${source_package} · ${words.collapsed(count, fixes)}`}
											source={source_package}
											ask={(cursor) => getFindingPage(id, source_package, group, cursor)}
										/>
									{/key}
								</li>
							{/if}
						{/each}
					</ul>
				</section>
			{/each}
		{:else}
			<p class="mt-5 max-w-[58ch] text-text-2">
				{isAssessed ? words.findings.none : words.findings.notAssessed}
			</p>
		{/if}
	{/snippet}
</AnswerFrame>
