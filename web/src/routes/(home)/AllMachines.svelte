<!-- Across all Machines: which ones report, and which ones are not assessed and why. -->
<script lang="ts">
	import type { Machine } from '#lib/api/client.js';
	import { browseWords } from '#lib/finding-words.js';
	import { homeWords } from '#lib/home-words.js';
	import { text } from '#lib/text.js';
	import { unknownOf } from '../machines/rows';
	import { linkTo, lists } from './links';
	import NumberLink from './NumberLink.svelte';
	import NumberRow from './NumberRow.svelte';
	import { withState } from './summary';

	interface Props {
		machines: Machine[];
		/** More Machines than this have only their number. */
		mostNames: number;
	}
	let { machines, mostNames }: Props = $props();
	const words = homeWords.machines.states;
	const states = ['reporting', 'not-reporting', 'not-assessed'] as const;
	const notAssessed = $derived(withState(machines, 'not-assessed'));
	const reasonOf = (machine: Machine) => text.machines.unknown[unknownOf(machine) ?? 'waiting'];
</script>

<!-- Safari takes the list role from a list without markers, and a screen reader then names no list. -->
<ul role="list" aria-label={text.machines.title} class="mt-3 max-w-[58ch]">
	{#each states as state (state)}
		<li class="border-t border-rule first:border-t-0">
			<NumberRow
				link={lists.machines(state)}
				count={browseWords.machines(withState(machines, state).length)}
			>
				{words[state]}
			</NumberRow>
		</li>
	{/each}
</ul>
{#if notAssessed.length && notAssessed.length <= mostNames}
	<ul role="list" aria-label={words['not-assessed']} class="text-second-line text-text-2">
		{#each notAssessed as machine (machine.id)}
			<li class="flex flex-wrap items-center gap-x-3">
				<NumberLink link={linkTo({ kind: 'machine', id: machine.id })} words={machine.name} />
				<span>{reasonOf(machine)}</span>
			</li>
		{/each}
	</ul>
{/if}
