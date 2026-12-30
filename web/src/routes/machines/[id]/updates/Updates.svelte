<!-- The offered updates of a Machine, each with its hold and the Findings that it fixes, and the age of the package lists. -->
<script lang="ts">
	import { getMachineUpdates, getUpdateFindingPage } from '#lib/api/client.js';
	import { findingWords } from '#lib/finding-words.js';
	import StaleText from '#lib/shell/StaleText.svelte';
	import { momentInWords } from '#lib/text.js';
	import AnswerFrame from '../AnswerFrame.svelte';
	import FindingRow from '../FindingRow.svelte';
	import { MachineAnswer } from '../machine-answer.svelte.js';
	import ManyFindings from '../ManyFindings.svelte';

	let { id }: { id: string } = $props();
	// svelte-ignore state_referenced_locally
	const answer = new MachineAnswer(id, getMachineUpdates);
	const words = findingWords.updates;
</script>

<AnswerFrame {answer} failed={words.failed} waiting={words.waiting}>
	{#snippet children({ updates, missing, lists_from, are_lists_old })}
		{#if lists_from}
			{const moment = $derived(momentInWords(lists_from))}
			<p class="mt-5 max-w-[58ch] text-text-2">
				{#if are_lists_old}
					<StaleText words={words.oldLists(moment)} />
				{:else}
					{words.listsFrom(moment)}
				{/if}
			</p>
		{/if}
		{#if updates?.length}
			<p class="mt-5 max-w-[58ch] text-text-2">{words.order}</p>
			<ul role="list" aria-label={findingWords.tabs.updates} class="mt-5">
				{#each updates as update (`${update.name} ${update.architecture}`)}
					<li class="border-t border-rule py-row-y-wide wrap-anywhere">
						<h3 class="text-row-title">
							{update.name}
							<span class="font-normal text-text-3">{update.architecture}</span>
						</h3>
						<p class="mt-1 font-mono text-mono-small text-text-2">
							{words.versions(update.installed_versions, update.offered_version)}
						</p>
						{#if update.is_held}<p class="mt-1 text-second-line">{words.held}</p>{/if}
						{#if !update.is_assessed}
							<p class="mt-1 text-second-line text-text-2">{words.notAssessed}</p>
						{:else if update.findings}
							<p class="mt-1 text-second-line text-text-2">{words.fixes(update.finding_count)}</p>
							{#if update.findings.length}
								<ul
									role="list"
									aria-label={`${update.name}: ${words.fixes(update.finding_count)}`}
									class="mt-1 pl-6"
								>
									{#each update.findings as finding (finding.id)}
										<FindingRow {finding} />
									{/each}
								</ul>
							{/if}
						{:else}
							{#key `${update.offered_version} ${update.finding_count}`}
								<ManyFindings
									title={words.fixes(update.finding_count)}
									ask={(cursor) => getUpdateFindingPage(id, update, cursor)}
								/>
							{/key}
						{/if}
					</li>
				{/each}
			</ul>
		{:else if updates}
			<p class="mt-5 max-w-[58ch] text-text-2">{words.none}</p>
		{:else if missing}
			<p class="mt-5 max-w-[58ch] text-text-2">{words.missing(missing)}</p>
		{:else}
			<p class="mt-5 max-w-[58ch] text-text-2">{words.waiting}</p>
		{/if}
	{/snippet}
</AnswerFrame>
