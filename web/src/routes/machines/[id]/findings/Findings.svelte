<!-- The tab Findings: the choice between the Findings of now, the accepted ones and the ones that ended, and the list of them. -->
<script lang="ts">
	import { untrack } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import type { MachineFindings } from '#lib/api/client.js';
	import { findingWords } from '#lib/finding-words.js';
	import { countInWords } from '#lib/report-words.js';
	import { riskWords } from '#lib/risk-words.js';
	import Segmented from '#lib/shell/Segmented.svelte';
	import { type Choice, queryOfState, readChoice } from './choice';
	import { queryOf, readFilter } from '../../rows';
	import FindingGroups from './FindingGroups.svelte';

	let { id }: { id: string } = $props();
	const words = findingWords.choice;
	/** An address opens one of them. A person can change it, and then the address changes too. */
	let choice = $state(untrack(() => readChoice(page.url.searchParams)));
	/** From the last answer to any choice, so that the buttons stay while another one loads. */
	let counts =
		$state.raw<
			Pick<MachineFindings, 'accepted_count' | 'fixed_count' | 'confirmed_count' | 'closed_count'>
		>();
	const numberOf = (count: number | undefined) => (count === undefined ? '' : countInWords(count));
	const options = $derived<{ value: Choice; label: string }[]>([
		{ value: 'now', label: words.now },
		{ value: 'accepted', label: riskWords.machine.choice(numberOf(counts?.accepted_count)) },
		{ value: 'fixed', label: words.fixed(numberOf(counts?.fixed_count)) },
		{ value: 'confirmed', label: words.confirmed(numberOf(counts?.confirmed_count)) },
		{ value: 'closed', label: words.closed(numberOf(counts?.closed_count)) }
	]);
	/** Most new Machines have none of the others, and then there is nothing to choose. */
	const hasChoice = $derived(
		choice !== 'now' ||
			Boolean(
				counts?.accepted_count ||
				counts?.fixed_count ||
				counts?.confirmed_count ||
				counts?.closed_count
			)
	);

	function choose(next: Choice) {
		choice = next;
		// The filter of the list of the Machines stays, and this is no step of Back.
		const filter = queryOf(readFilter(page.url.searchParams));
		const query = [filter, queryOfState(next)].filter(Boolean).join('&');
		const path = `machines/${id}/findings` as const;
		goto(resolve(query ? (`${path}?${query}` as const) : path), {
			replace: true,
			reset: false
		});
	}
</script>

{#if hasChoice}
	<div class="mt-5">
		<Segmented title={words.title} isTitleHidden {options} value={choice} onchange={choose} />
	</div>
{/if}
{#key choice}
	<FindingGroups {id} {choice} onanswer={(answer) => (counts = answer)} />
{/key}
