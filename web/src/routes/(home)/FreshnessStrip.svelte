<!-- How new the facts on Home are: the age of the data, how many Machines report, and the silent ones. -->
<script lang="ts">
	import { resolve } from '$app/paths';
	import type { Machine, VulnerabilityData } from '#lib/api/client.js';
	import { homeWords } from '#lib/home-words.js';
	import { getSessionStatus } from '#lib/session.svelte.js';
	import StaleText from '#lib/shell/StaleText.svelte';
	import { type Link, linkTo, lists } from './links';
	import NumberLink from './NumberLink.svelte';
	import { withState } from './summary';

	interface Props {
		machines: Machine[] | undefined;
		/** `undefined` until Infra answers, and `null` without data. */
		data: VulnerabilityData['active'] | undefined;
		/** More Machines than this have only their number. */
		mostNames: number;
	}
	let { machines, data, mostNames }: Props = $props();
	const words = homeWords.strip;
	const session = getSessionStatus();
	const silent = $derived(withState(machines ?? [], 'not-reporting'));
	const reporting = $derived(withState(machines ?? [], 'reporting').length);
</script>

{#snippet stale(link: Link, sentence: string)}
	<li>
		<a
			href="{resolve(link.path)}?{link.query}"
			class="inline-flex min-h-6 items-center rounded-sm wrap-anywhere text-amber underline underline-offset-3"
		>
			<StaleText words={sentence} />
		</a>
	</li>
{/snippet}

<section
	aria-label={words.title}
	class="border-t border-rule bg-paper px-detail-cell-x py-4 text-meta text-text-2"
>
	<ul role="list" class="flex flex-wrap items-center gap-x-6 gap-y-2">
		{#if data === null}
			<li><StaleText words={words.noData} /></li>
		{:else if data?.is_old}
			<li><StaleText words={words.data(data.seconds_since_publication)} /></li>
		{:else if data}
			<li>{words.data(data.seconds_since_publication)}</li>
		{/if}
		{#if machines?.length}
			<li>
				<NumberLink
					link={lists.machines('reporting')}
					words={words.report(reporting, machines.length)}
				/>
			</li>
		{/if}
		{#if silent.length > mostNames}
			{@render stale(lists.machines('not-reporting'), words.silent(silent.length))}
		{:else}
			{#each silent as machine (machine.id)}
				{@render stale(linkTo({ kind: 'machine', id: machine.id }), words.silentOne(machine))}
			{/each}
		{/if}
		{#if session.canManageSettings}
			<li>
				<NumberLink
					link={{ path: 'settings/vulnerability-data', query: '' }}
					words={words.settings}
				/>
			</li>
		{/if}
	</ul>
</section>
