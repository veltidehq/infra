<!-- What each tab of a Machine has above it: its menu, its trouble, what Infra does not know about it, and the tabs. -->
<script lang="ts">
	import type { Snippet } from 'svelte';
	import { page } from '$app/state';
	import type { Path } from '$app/types';
	import { findingWords as words } from '#lib/finding-words.js';
	import { countInWords } from '#lib/report-words.js';
	import { getMachineStatus } from '#lib/machines.svelte.js';
	import StaleText from '#lib/shell/StaleText.svelte';
	import Tabs from '#lib/shell/Tabs.svelte';
	import { dayAndTimeInWords, text } from '#lib/text.js';
	import { getOpenMachine } from '../open-machine.svelte.js';
	import { queryOf, readFilter } from '../rows';
	import Conflict from './Conflict.svelte';
	import MachineMenu from './MachineMenu.svelte';
	import Replacement from './Replacement.svelte';
	import { TABS, type Tab, tabOf } from './tabs';

	let { id, children }: { id: string; children: Snippet } = $props();
	const machines = getMachineStatus();
	const opened = getOpenMachine();
	/** This Machine in the last list. */
	const machine = $derived(machines.latest?.find((machine) => machine.id === id));
	const assessment = $derived(machine?.assessment);
	const unknown = $derived.by(() => {
		if (assessment?.state === 'no_data') return words.noData;
		if (assessment?.state === 'no_packages') return words.noPackages;
		// Before the first report, there is nothing to match.
		const isMatching = assessment?.state === 'waiting' && machine?.last_reported_at !== null;
		return isMatching ? words.waiting : undefined;
	});
	const names: Record<Tab, string> = {
		'': words.tabs.overview,
		'/findings': words.tabs.findings,
		'/updates': words.tabs.updates
	};
	const counts = $derived<Record<Tab, number | null | undefined>>({
		'': undefined,
		'/findings': assessment?.finding_count,
		'/updates': assessment?.update_count
	});
	const tabs = $derived(
		TABS.map((tab) => {
			const count = counts[tab];
			return {
				path: `machines/${id}${tab}` satisfies Path as Path,
				name: names[tab],
				// An unknown number is no zero.
				count: typeof count === 'number' ? countInWords(count) : undefined,
				isOpen: tab === tabOf(page.route.id)
			};
		})
	);
</script>

<MachineMenu {id} />
{#if machine?.revoked_at}
	<p bind:this={opened.revokedLine} tabindex="-1" class="mt-5 max-w-[58ch]">
		{text.machine.revokedOn(dayAndTimeInWords(machine.revoked_at).day)}
	</p>
{:else if machine?.conflict_since}
	<Conflict since={machine.conflict_since} />
{/if}
<Replacement {machine} />
{#if unknown}<p class="mt-5 max-w-[58ch]">{unknown}</p>{/if}
{#if assessment?.is_release_ended}
	<p class="mt-5 max-w-[58ch]"><StaleText words={words.releaseEnded} /></p>
{/if}
<Tabs label={words.tabs.label} {tabs} query={queryOf(readFilter(page.url.searchParams))} />
{@render children()}
