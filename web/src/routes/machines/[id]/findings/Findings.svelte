<!-- The tab Findings: the choice between the Findings that a Machine has now and the ones that ended, and the list of them. -->
<script lang="ts">
	import { untrack } from 'svelte';
	import { page } from '$app/state';
	import type { MachineFindings } from '#lib/api/client.js';
	import { findingWords } from '#lib/finding-words.js';
	import { countInWords } from '#lib/report-words.js';
	import Segmented from '#lib/shell/Segmented.svelte';
	import { type Choice, readChoice } from './choice';
	import FindingGroups from './FindingGroups.svelte';

	let { id }: { id: string } = $props();
	const words = findingWords.choice;
	/** An address opens one of them, and then only a person changes it. */
	let choice = $state(untrack(() => readChoice(page.url.searchParams)));
	/** From the last answer to any choice, so that the buttons stay while another one loads. */
	let counts = $state.raw<Pick<MachineFindings, 'fixed_count' | 'confirmed_count'>>();
	const numberOf = (count: number | undefined) => (count === undefined ? '' : countInWords(count));
	const options = $derived<{ value: Choice; label: string }[]>([
		{ value: 'now', label: words.now },
		{ value: 'fixed', label: words.fixed(numberOf(counts?.fixed_count)) },
		{ value: 'confirmed', label: words.confirmed(numberOf(counts?.confirmed_count)) }
	]);
	/** Most new Machines have none that ended, and then there is nothing to choose. */
	const hasChoice = $derived(
		choice !== 'now' || Boolean(counts?.fixed_count || counts?.confirmed_count)
	);
</script>

{#if hasChoice}
	<div class="mt-5">
		<Segmented
			title={words.title}
			isTitleHidden
			{options}
			value={choice}
			onchange={(value) => (choice = value)}
		/>
	</div>
{/if}
{#key choice}
	<FindingGroups {id} {choice} onanswer={(answer) => (counts = answer)} />
{/key}
