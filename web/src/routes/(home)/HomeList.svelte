<!-- The list column of Home: the first rows of both lists, the numbers of the open Findings, and the one lime action. -->
<script lang="ts">
	import { tick } from 'svelte';
	import { browseWords, findingWords } from '#lib/finding-words.js';
	import { homeWords as words } from '#lib/home-words.js';
	import { getMachineStatus } from '#lib/machines.svelte.js';
	import { PAGE_TITLE, focusTitle } from '#lib/shell/titles.js';
	import { text } from '#lib/text.js';
	import { Button, ButtonLink } from '#lib/ui/button/index.js';
	import { queryOf } from '../findings/filter';
	import ManyVulnerabilities from '../findings/ManyVulnerabilities.svelte';
	import VulnerabilityRow from '../findings/VulnerabilityRow.svelte';
	import MachineRow from '../machines/MachineRow.svelte';
	import FindingNumbers from './FindingNumbers.svelte';
	import { type HomeLists, MOST_ROWS, idOf } from './home-lists.svelte.js';
	import { type Choice, NEEDS_ATTENTION, lists as links } from './links';
	import NumberLink from './NumberLink.svelte';
	import type { Facts } from './summary';

	interface Props {
		lists: HomeLists;
		facts: Facts;
		/** What the detail beside the list shows. */
		selected: Choice | undefined;
	}
	let { lists, facts, selected }: Props = $props();
	const status = getMachineStatus();
	const newestMachines = $derived(new Map(status.latest?.map((one) => [one.id, one])));
	const newestRows = $derived(new Map(lists.newest.map((one) => [idOf(one), one])));
	const hasRows = $derived(Boolean(lists.rows?.length || lists.machines?.length));
	const openCve = $derived(selected?.kind === 'cve' ? selected.id : undefined);
	/** Not while the answer about the vulnerabilities is still to come, because it can bring the other action. */
	const canCheck = $derived(
		Boolean(facts.toCheck && !facts.isNew && (lists.latest || lists.failures))
	);
	const olderNameOf = (id: string) =>
		newestMachines.get(newestMachines.get(id)?.possible_replacement_of ?? '')?.name;

	async function update() {
		lists.update();
		await tick();
		focusTitle(PAGE_TITLE);
	}

	async function tryAgain(ask: () => Promise<void>) {
		const focused = document.activeElement;
		await ask();
		await tick();
		// The button with the focus went away.
		if (focused && !focused.isConnected && document.activeElement === document.body)
			focusTitle(PAGE_TITLE);
	}
</script>

{#snippet skeleton(rows: number)}
	<div aria-hidden="true" class="mt-3 px-list-gutter">
		{#each { length: rows }, row (row)}
			<div class="border-t border-rule py-row-y first:border-t-0">
				<div class="h-5 w-48 max-w-full rounded-sm bg-chip"></div>
				<div class="mt-1.5 h-4 w-32 rounded-sm bg-chip"></div>
			</div>
		{/each}
	</div>
{/snippet}

{#snippet failure(sentence: string, failures: number, isAsking: boolean, ask: () => Promise<void>)}
	<div
		class="mb-3 flex flex-wrap items-center gap-x-6 gap-y-3 bg-clay-wash px-list-gutter py-[18px]"
	>
		<!-- A new element makes a screen reader say the sentence again after a try that failed. -->
		{#key failures}
			<p role="alert" class="min-w-0 flex-1 basis-40">{sentence}</p>
		{/key}
		<Button variant="secondary" onclick={() => tryAgain(ask)} aria-disabled={isAsking}>
			{isAsking ? findingWords.trying : findingWords.tryAgain}
		</Button>
	</div>
{/snippet}

<!-- With rows, the line has its room before it has its text, so that no row moves when something changes. -->
<div
	class={[
		'flex flex-wrap items-center gap-x-6 gap-y-2 px-list-gutter',
		hasRows && '-mt-3 mb-3 py-2',
		lists.hasChanged && 'bg-chip'
	]}
>
	<p
		data-room={hasRows ? browseWords.changed : ''}
		class="grid font-medium before:invisible before:col-start-1 before:row-start-1 before:content-[attr(data-room)]"
	>
		<span role="status" class="col-start-1 row-start-1">
			{lists.hasChanged ? browseWords.changed : ''}
		</span>
	</p>
	{#if hasRows}
		<Button
			variant="secondary"
			size="sm"
			class={lists.hasChanged ? 'bg-canvas' : 'invisible'}
			onclick={update}
		>
			{browseWords.update}
		</Button>
	{/if}
</div>
<div class="pb-9">
	<div aria-busy={lists.isAsking && !lists.latest}>
		{#if lists.rows?.length}
			<section>
				<h2 id="needs-attention" class="px-list-gutter pb-3 text-group-heading">
					{words.attention.title}
				</h2>
				<!-- Safari takes the list role from a list without markers, and a screen reader then names no list. -->
				<ul role="list" aria-labelledby="needs-attention">
					{#each lists.rows as old (idOf(old))}
						{const { group, row } = $derived(newestRows.get(idOf(old)) ?? old)}
						<li>
							{#if row.vulnerability}
								<VulnerabilityRow
									one={row.vulnerability}
									hasSeverity
									ended={undefined}
									query=""
									isSelected={row.vulnerability.id === openCve}
									isOnHome
								/>
							{:else if row.many}
								<ManyVulnerabilities
									source={row.source_package}
									many={row.many}
									{group}
									filter={NEEDS_ATTENTION}
									ended={undefined}
									query={queryOf(NEEDS_ATTENTION)}
									openId={openCve}
									isOnHome
								/>
							{/if}
						</li>
					{/each}
				</ul>
			</section>
		{:else if !lists.latest && lists.failures}
			{@render failure(browseWords.failed, lists.failures, lists.isAsking, lists.ask)}
		{:else if !lists.latest}
			{@render skeleton(3)}
		{/if}
	</div>
	<div
		aria-busy={lists.isAskingMachines && !status.latest}
		class={lists.rows?.length && lists.machines?.length ? 'mt-9' : undefined}
	>
		{#if lists.machines?.length}
			<section>
				<h2 id="machines-to-check" class="px-list-gutter pb-3 text-group-heading">
					{words.check.title}
				</h2>
				<ul role="list" aria-labelledby="machines-to-check">
					{#each lists.machines as machine (machine.id)}
						<li>
							<MachineRow
								machine={newestMachines.get(machine.id) ?? machine}
								isRemoved={!newestMachines.has(machine.id)}
								olderName={olderNameOf(machine.id)}
								query=""
								isSelected={selected?.kind === 'machine' && selected.id === machine.id}
								isOnHome
							/>
						</li>
					{/each}
				</ul>
				{#if facts.toCheck && facts.toCheck > MOST_ROWS}
					<p class="px-list-gutter pt-3">
						<NumberLink link={links.machines('to-check')} words={words.check.all(facts.toCheck)} />
					</p>
				{/if}
			</section>
		{:else if !status.latest && lists.machineFailures}
			{@render failure(
				text.machines.failed,
				lists.machineFailures,
				lists.isAskingMachines,
				lists.askForMachines
			)}
		{:else if !status.latest}
			{@render skeleton(2)}
		{/if}
	</div>
	{#if lists.latest && facts.attention !== undefined}
		<div class={hasRows ? 'mt-9' : undefined}>
			<FindingNumbers numbers={lists.latest} />
		</div>
	{/if}
	{#if facts.attention || canCheck}
		<div class="mt-9 px-list-gutter">
			{#if facts.attention}
				<ButtonLink {...links.needsAttention} class="w-full shrink py-2 whitespace-normal">
					{words.attention.review(facts.attention)}
				</ButtonLink>
			{:else}
				<ButtonLink {...links.machines('to-check')} class="w-full shrink py-2 whitespace-normal">
					{words.check.check(facts.toCheck ?? 0)}
				</ButtonLink>
			{/if}
		</div>
	{/if}
</div>
