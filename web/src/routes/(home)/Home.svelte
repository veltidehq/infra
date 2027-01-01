<!-- Home: what needs somebody, what Infra does not know, and how new the facts are. -->
<script lang="ts">
	import { tick } from 'svelte';
	import { MediaQuery } from 'svelte/reactivity';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import type { Machine, VulnerabilityData } from '#lib/api/client.js';
	import { homeWords as words } from '#lib/home-words.js';
	import { getMachineStatus } from '#lib/machines.svelte.js';
	import Columns from '#lib/shell/Columns.svelte';
	import DataLine from '#lib/shell/DataLine.svelte';
	import Icon from '#lib/shell/Icon.svelte';
	import SpokenWords from '#lib/shell/SpokenWords.svelte';
	import { DETAIL_TITLE, PAGE_TITLE, focusTitle } from '#lib/shell/titles.js';
	import { text } from '#lib/text.js';
	import { vulnerabilityWords } from '#lib/vulnerability-words.js';
	import VulnerabilityOverview from '../findings/[id]/Overview.svelte';
	import VulnerabilityFrame from '../findings/[id]/VulnerabilityFrame.svelte';
	import {
		OpenVulnerability,
		setOpenVulnerability
	} from '../findings/open-vulnerability.svelte.js';
	import MachineFrame from '../machines/[id]/MachineFrame.svelte';
	import MachineOverview from '../machines/[id]/Overview.svelte';
	import { OpenMachine, setOpenMachine } from '../machines/open-machine.svelte.js';
	import AllMachines from './AllMachines.svelte';
	import FreshnessStrip from './FreshnessStrip.svelte';
	import { HomeLists } from './home-lists.svelte.js';
	import HomeList from './HomeList.svelte';
	import { isPossible, linkTo, readChoice } from './links';
	import NumberLink from './NumberLink.svelte';
	import Steps from './Steps.svelte';
	import { factsOf, summaryOf } from './summary';

	/** More silent or not assessed Machines than this have only their number. */
	const MOST_NAMES = 3;

	const status = getMachineStatus();
	const lists = new HomeLists();
	const openedCve = new OpenVulnerability((sentence) => {
		say(sentence);
		lists.renew();
	});
	setOpenVulnerability(openedCve);
	const openedMachine = new OpenMachine(leave);
	setOpenMachine(openedMachine);
	/** `null` without data, and `undefined` until Infra answers. */
	let data = $state.raw<VulnerabilityData['active']>();
	let said = $state({ words: '', count: 0 });
	// Below this width, the list and the detail never show together, so only a choice opens something.
	const hasTwoColumns = new MediaQuery('width >= 64rem');

	const machines = $derived(status.latest);
	const facts = $derived(factsOf({ findings: lists.latest, machines, data }));
	const choice = $derived(readChoice(page.url.searchParams));
	const open = $derived(choice ?? (facts.isNew ? undefined : lists.first));
	const selected = $derived(hasTwoColumns.current ? open : undefined);
	/** In one column without a choice, the list is above the detail. */
	const shown = $derived(choice ?? selected);
	const isMissing = $derived.by(() => {
		if (!shown) return false;
		const { missing } = shown.kind === 'cve' ? openedCve : openedMachine;
		return missing === shown.id || !isPossible(shown);
	});
	/** Only when nothing is left in both lists, also not from before. */
	const isAllClear = $derived(facts.isAllClear && !lists.rows?.length && !lists.machines?.length);
	const detailTitle = $derived.by(() => {
		if (shown?.kind === 'cve') return isMissing ? vulnerabilityWords.notFound : shown.id;
		if (shown) {
			const name = machines?.find(({ id }) => id === shown.id)?.name;
			return isMissing ? text.machine.notFound.title : (name ?? text.machine.title);
		}
		if (facts.isNew) return words.steps.title;
		return isAllClear ? words.allClear.title : words.machines.title;
	});

	function say(sentence: string) {
		said = { words: sentence, count: said.count + 1 };
	}

	/** The open Machine ended, so its row and its numbers go at once. */
	async function leave({ id, name }: Machine, older?: Machine) {
		const next = older && linkTo({ kind: 'machine', id: older.id });
		await goto(resolve(next ? (`/?${next.query}` as const) : '/'));
		const dropped = lists.drop(id);
		await tick();
		focusTitle(older ? DETAIL_TITLE : PAGE_TITLE);
		say(older ? text.machine.replacement.continued(older.name) : text.machines.removed(name));
		await dropped;
	}
</script>

<!-- Outside of the list, which a narrow window hides while something is open. -->
<SpokenWords spoken={said} />
<SpokenWords spoken={openedMachine.spoken} />
<Columns
	title={words.title}
	{detailTitle}
	back={choice ? { path: '', query: '', label: text.backTo(words.title) } : undefined}
	hasClosedRows
>
	{#snippet summary()}
		{#each summaryOf( { ...facts, isAllClear } ) as part, place (place)}{#if typeof part === 'string'}{part}{:else}<NumberLink
					{...part}
				/>{/if}{/each}
	{/snippet}
	{#snippet list()}
		<DataLine hasAge hasOwnStep={facts.isNew && !shown} onanswer={(active) => (data = active)} />
		<HomeList {lists} {facts} {selected} />
	{/snippet}
	{#if shown && !isPossible(shown)}
		{#if shown.kind === 'cve'}
			<p class="mt-6 max-w-[58ch] text-text-2">{vulnerabilityWords.notFoundDetail}</p>
		{/if}
	{:else if shown?.kind === 'cve'}
		{#key shown.id}
			<VulnerabilityFrame id={shown.id}><VulnerabilityOverview id={shown.id} /></VulnerabilityFrame>
		{/key}
	{:else if shown}
		{#if !isMissing}
			{#key shown.id}
				<MachineFrame id={shown.id}><MachineOverview id={shown.id} /></MachineFrame>
			{/key}
		{/if}
	{:else if facts.isNew}
		<Steps
			hasData={data === undefined ? undefined : data !== null}
			hasMachine={machines && machines.length > 0}
		/>
	{:else if isAllClear}
		<div class="mt-5 flex items-center gap-4">
			<span
				class="grid size-12 shrink-0 place-items-center rounded-full bg-lime-wash text-forest-ink ring-4 ring-lime-ring"
			>
				<Icon name="tick" />
			</span>
			<p class="max-w-[58ch] min-w-0">{words.allClear.detail}</p>
		</div>
	{/if}
	<div class="-mx-detail-cell-x -mb-detail-cell-y">
		{#if machines?.length}
			<div
				class={[
					'px-detail-cell-x pb-detail-cell-y',
					(shown || facts.isNew || isAllClear) && 'mt-9 border-t border-rule bg-paper pt-6'
				]}
			>
				{#if shown || facts.isNew || isAllClear}
					<h2 class="text-inspector-title">{words.machines.title}</h2>
				{/if}
				<AllMachines {machines} mostNames={MOST_NAMES} />
			</div>
		{/if}
		<FreshnessStrip {machines} {data} mostNames={MOST_NAMES} />
	</div>
</Columns>
