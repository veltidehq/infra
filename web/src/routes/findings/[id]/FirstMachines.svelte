<!-- The first Machines of a CVE, for a choice of them, with a link to all. -->
<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import type { AffectedMachine, VulnerabilityMachines } from '#lib/api/client.js';
	import { findingWords, systemInWords } from '#lib/finding-words.js';
	import { restartInWords } from '#lib/restart-words.js';
	import { returnedInWords, riskWords } from '#lib/risk-words.js';
	import Segmented from '#lib/shell/Segmented.svelte';
	import StatusChip from '#lib/shell/StatusChip.svelte';
	import { chipInWords, hasEnded } from '#lib/state-words.js';
	import { text } from '#lib/text.js';
	import { vulnerabilityWords } from '#lib/vulnerability-words.js';
	import { queryOfAffected } from '../../machines/[id]/findings/choice';
	import { queryOf, readFilter } from '../filter';
	import Failure from './Failure.svelte';
	import { FIRST_ORDER, sorted } from './machines/table';
	import Skeleton from './Skeleton.svelte';
	import type { VulnerabilityAnswer } from './vulnerability-answer.svelte.js';

	const MOST_ROWS = 5;
	const words = vulnerabilityWords.machines;
	type Segment = keyof typeof words.segments;
	const options = (Object.keys(words.segments) as Segment[]).map((value) => ({
		value,
		label: words.segments[value]
	}));

	let { id, answer }: { id: string; answer: VulnerabilityAnswer<VulnerabilityMachines> } = $props();
	let segment = $state<Segment>('all');
	/** In the first order of the table, because "See all" opens it. */
	const machines = $derived(answer.latest && sorted(answer.latest.machines, FIRST_ORDER));
	const available = $derived(machines?.filter(({ fix }) => fix === 'available') ?? []);
	const now = $derived(machines?.filter(({ state }) => !hasEnded(state)) ?? []);
	const restarts = $derived(machines?.filter(({ restart }) => restart).length ?? 0);
	const chosen = $derived.by(() => {
		if (segment === 'available') return available;
		return machines?.filter(({ fix }) => segment === 'all' || fix !== 'available') ?? [];
	});
	/** The next step, or the state when no step is left. */
	const stepOf = (one: AffectedMachine) =>
		one.fix ? findingWords.fixes[one.fix] : chipInWords(one);
	const query = $derived(queryOf(readFilter(page.url.searchParams)));
	const linkClass =
		'inline-flex min-h-6 items-center rounded-sm text-forest-ink underline underline-offset-3';
</script>

<h3 id="first-machines" class="mt-6 text-cell-heading">{words.title}</h3>
{#if machines}
	<div class="mt-3">
		<Segmented
			title={words.title}
			isTitleHidden
			{options}
			value={segment}
			onchange={(value) => (segment = value)}
		/>
	</div>
	<p class="mt-3 text-second-line text-text-2">
		{words.summary(now.length, available.length, restarts)}
	</p>
	{#if chosen.length}
		<!-- Safari takes the list role from a list without markers, and a screen reader then names no list. -->
		<ul role="list" aria-labelledby="first-machines" class="mt-2">
			{#each chosen.slice(0, MOST_ROWS) as one (one.id)}
				{const { id, name, system, release, restart } = $derived(one)}
				{const state = $derived(queryOfAffected(one))}
				<li class="border-t border-rule py-row-y-summary first:border-t-0">
					<p class="text-row-title wrap-anywhere">
						{#if one.is_removed}
							{name} <span class="font-normal text-text-3">{text.removed}</span>
						{:else}
							<a
								href="{resolve(`machines/${id}/findings`)}{state && `?${state}`}"
								class={linkClass}
							>
								{name}
							</a>
						{/if}
					</p>
					{#if one.accepted_risk}
						<p class="mt-1.5"><StatusChip icon="flag" words={riskWords.chip} /></p>
					{:else if one.returned_risk}
						<p class="mt-1 text-second-line text-text-2">{returnedInWords(one.returned_risk)}</p>
					{/if}
					<p class="mt-1 text-second-line text-text-2">
						{#if system !== null && release !== null}{systemInWords(system, release)} ·{/if}
						{stepOf(one)}{restart ? ` · ${restartInWords(restart)}` : ''}
					</p>
				</li>
			{/each}
		</ul>
	{:else}
		<p class="mt-3">{words.none[segment]}</p>
	{/if}
	{#if machines.length > MOST_ROWS}
		<p class="mt-2">
			<a
				href="{resolve(`findings/${id}/machines`)}{query && `?${query}`}"
				class={['font-medium', linkClass]}
			>
				{words.seeAll(machines.length)}
			</a>
		</p>
	{/if}
{:else if answer.failures}
	<Failure
		words={words.failed}
		failures={answer.failures}
		isAsking={answer.isAsking}
		ask={answer.ask}
	/>
{:else}
	<Skeleton rows={5} />
{/if}
