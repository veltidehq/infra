<!-- The frame of the Machines: the list with its groups and filters, and the steps to add one. -->
<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { MediaQuery } from 'svelte/reactivity';
	import { afterNavigate, beforeNavigate, goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import type { Path } from '$app/types';
	import { type Machine, refusalOf } from '#lib/api/client.js';
	import { getMachineStatus } from '#lib/machines.svelte.js';
	import { getSessionStatus } from '#lib/session.svelte.js';
	import Columns from '#lib/shell/Columns.svelte';
	import ErrorPage from '#lib/shell/ErrorPage.svelte';
	import { DETAIL_TITLE, PAGE_TITLE, focusTitle } from '#lib/shell/titles.js';
	import { text } from '#lib/text.js';
	import { Button } from '#lib/ui/button/index.js';
	import { ignoreHeldEnter } from '../settings/joining/held-enter';
	import AddMachine from './AddMachine.svelte';
	import Filters from './Filters.svelte';
	import MachineRow from './MachineRow.svelte';
	import { OpenMachine, setOpenMachine } from './open-machine.svelte.js';
	import { type Filter, changesOf, fits, groupsOf, queryOf, readFilter } from './rows';

	/** A Machine must appear 6 s after its join, and the answer needs time too. */
	const ASK_EVERY_MS = 4000;
	const ADD_BUTTON = 'add-machine';
	/** The line for changes has room for this number. */
	const MOST_CHANGES = 99;
	/** A search is in the address so long after the last key. */
	const SEARCH_PAUSE_MS = 300;

	let { children } = $props();
	const session = getSessionStatus();
	const machines = getMachineStatus();
	const opened = new OpenMachine();
	setOpenMachine(opened);
	const words = text.machines;
	/** The list that the person opened or updated last. It decides the place of each row. Only an empty one changes by itself. */
	let shown = $state.raw<Machine[]>();
	let filter = $state.raw(readFilter(page.url.searchParams));
	let isAsking = $state(false);
	let failures = $state(0);
	let isAdding = $state(false);
	/** For a screen reader. Each one is a new element, because the same words again would say nothing. */
	let said = $state({ words: '', count: 0 });
	let failure = $state<HTMLElement>();
	let isAlive = true;
	let searchTimer: ReturnType<typeof setTimeout> | undefined;

	/** The last useful list. It gives the text of each row. */
	const latest = $derived(machines.latest ?? shown ?? []);
	const newest = $derived(new Map(latest.map((machine) => [machine.id, machine])));
	const query = $derived(queryOf(filter));
	const groups = $derived(groupsOf(shown ?? [], filter));
	const empty = $derived.by(() => {
		if (!shown?.length || groups.length) return undefined;
		const isStateEmpty = !shown.some((machine) => fits(machine, { ...filter, search: '' }));
		return isStateEmpty ? 'state' : 'search';
	});
	const change = $derived.by(() => {
		const { joined, moved } = changesOf(shown ?? latest, latest, filter);
		if (joined && moved) return words.changes(joined + moved);
		if (moved) return words.moved(moved);
		return joined ? words.newOnes(joined) : '';
	});
	const openId = $derived(page.params.id);
	/** The newest list can have the open Machine before its row is there. */
	const openName = $derived(newest.get(openId ?? '')?.name);
	const hasSteps = $derived(
		!openId && session.canManageMachines && shown && (isAdding || !shown.length)
	);
	// Below this width, the list and the detail never show together, so no row is the open one.
	const hasTwoColumns = new MediaQuery('width >= 64rem');

	async function ask() {
		if (isAsking) return;
		isAsking = true;
		const answer = await machines.ask();
		const refusal = refusalOf(answer);
		// The sign-in page then takes the place of this one, or the steps go away.
		if (refusal === 'signed_out' || refusal === 'forbidden') await session.ask();
		if (!isAlive) return;
		isAsking = false;
		if (answer && 'data' in answer) await take(answer.data.machines);
		// With rows, the page keeps what it shows, and the band of the layout says that Infra is away.
		else if (!shown) failures += 1;
	}

	async function take(machines: Machine[]) {
		if (shown?.length) return;
		const hadFocus = failure?.contains(document.activeElement);
		if (shown && machines.length) say(words.joined(machines.map((machine) => machine.name)));
		// The steps that are open in an empty list stay when the first Machine comes.
		if (!machines.length) isAdding = true;
		shown = machines;
		await tick();
		if (hadFocus) focusTitle(PAGE_TITLE);
	}

	function askAgain() {
		if (shown && document.visibilityState === 'visible') ask();
	}

	async function update() {
		shown = latest;
		await tick();
		focusTitle(PAGE_TITLE);
	}

	/** A change of the filter is an action of the person, so it takes the newest list. */
	function useFilter(next: Filter) {
		filter = next;
		if (shown) shown = latest;
	}

	function changeFilter(next: Filter) {
		const isNewState = next.state !== filter.state;
		useFilter(next);
		clearTimeout(searchTimer);
		if (isNewState) writeAddress(false);
		else searchTimer = setTimeout(() => writeAddress(true), SEARCH_PAUSE_MS);
	}

	/** A new state is a step of Back, and a search is none. */
	function writeAddress(replace: boolean) {
		sayCount();
		const path: Path = openId ? `machines/${openId}` : 'machines';
		goto(query ? resolve(`${path}?${query}`) : resolve(path), { replace, reset: false });
	}

	function say(sentence: string) {
		said = { words: sentence, count: said.count + 1 };
	}

	/** Without a list, nobody knows the number. */
	function sayCount() {
		if (shown) say(words.count(groups.reduce((sum, { rows }) => sum + rows.length, 0)));
	}

	async function add() {
		// The steps take the place of the open Machine.
		if (openId) await goto(query ? resolve(`machines?${query}`) : resolve('machines'));
		isAdding = true;
		await tick();
		focusTitle(DETAIL_TITLE);
	}

	/** Goes back to the list. Without a Machine, there is nothing to go back to. */
	async function close() {
		if (shown?.length) isAdding = false;
		await tick();
		const button = document.getElementById(ADD_BUTTON);
		if (button) button.focus();
		else focusTitle(DETAIL_TITLE);
	}

	// A row that opens closes the steps, and with them a new proof.
	$effect(() => {
		if (openId) isAdding = false;
	});

	beforeNavigate(() => clearTimeout(searchTimer));
	afterNavigate(({ type }) => {
		// NOTE: not after a `goto`, because a person can type on before the address of the last text is there.
		if (type === 'goto') return;
		const next = readFilter(page.url.searchParams);
		if (queryOf(next) === query) return;
		useFilter(next);
		sayCount();
	});

	onMount(() => {
		ask();
		const timer = setInterval(askAgain, ASK_EVERY_MS);
		return () => {
			clearInterval(timer);
			clearTimeout(searchTimer);
			isAlive = false;
		};
	});
</script>

<svelte:document onvisibilitychange={askAgain} />

{#if openId && opened.missing === openId}
	<ErrorPage words={text.machine.notFound} />
{:else}
	<Columns
		title={words.title}
		summary={words.summary}
		detailTitle={openId
			? (openName ?? text.machine.title)
			: hasSteps
				? words.add
				: words.detailTitle}
		back={openId ? { path: 'machines', query, label: text.backTo(words.title) } : undefined}
		hasClosedRows={Boolean(hasSteps)}
	>
		{#snippet list()}
			<!-- Both are always there, because a screen reader follows only a region that was there before its text. -->
			<p role="status" class="sr-only">
				{#key said.count}<span>{said.words}</span>{/key}
			</p>
			{#if shown?.length}
				<Filters {filter} {empty} onchange={changeFilter} />
			{/if}
			<!-- With rows, the line has its room before it has its text, so that no row moves when something changes. -->
			<div
				class={[
					'flex flex-wrap items-center gap-x-6 gap-y-2 px-list-gutter',
					shown?.length && '-mt-3 mb-3 py-2',
					change && 'bg-chip'
				]}
			>
				<p
					data-room={shown?.length ? words.moved(MOST_CHANGES) : ''}
					class="grid font-medium before:invisible before:col-start-1 before:row-start-1 before:content-[attr(data-room)]"
				>
					<span role="status" class="col-start-1 row-start-1">
						{change}
					</span>
				</p>
				{#if shown?.length}
					<Button
						variant="secondary"
						size="sm"
						class={change ? 'bg-canvas' : 'invisible'}
						onclick={update}
					>
						{words.update}
					</Button>
				{/if}
			</div>
			<div aria-busy={isAsking && !shown} class="pb-9">
				{#if shown?.length}
					{#each groups as { group, rows } (group)}
						<section class="not-first:mt-9">
							<h2 id="group-{group}" class="px-list-gutter pb-3 text-group-heading">
								{words.groups[group]} <span class="text-text-3">{rows.length}</span>
							</h2>
							<!-- Safari takes the list role from a list without markers, and a screen reader then names no list. -->
							<ul role="list" aria-labelledby="group-{group}">
								{#each rows as machine (machine.id)}
									<li>
										<MachineRow
											machine={newest.get(machine.id) ?? machine}
											{query}
											isSelected={hasTwoColumns.current && machine.id === openId}
										/>
									</li>
								{/each}
							</ul>
						</section>
					{/each}
					{#if session.canManageMachines}
						<div class="mt-6 px-list-gutter">
							<Button id={ADD_BUTTON} variant="secondary" onclick={add} onkeydown={ignoreHeldEnter}>
								{words.add}
							</Button>
						</div>
					{/if}
				{:else if shown}
					<p class="px-list-gutter">{words.none}</p>
					{#if !session.canManageMachines}
						<p class="mt-2 px-list-gutter text-text-2">{words.ask}</p>
					{/if}
				{:else if failures}
					<div
						bind:this={failure}
						class="flex flex-wrap items-center gap-x-6 gap-y-3 bg-clay-wash px-list-gutter py-[18px]"
					>
						<!-- A new element makes a screen reader say the sentence again after a try that failed. -->
						{#key failures}
							<p role="alert" class="min-w-0 flex-1 basis-40">{words.failed}</p>
						{/key}
						<Button variant="secondary" onclick={ask} aria-disabled={isAsking}>
							{isAsking ? words.trying : words.tryAgain}
						</Button>
					</div>
				{:else}
					<div aria-hidden="true" class="px-list-gutter">
						{#each { length: 4 }, row (row)}
							<div class="border-t border-rule py-row-y-wide first:border-t-0">
								<div class="h-5 w-32 rounded-sm bg-chip"></div>
								<div class="mt-1.5 h-4 w-48 max-w-full rounded-sm bg-chip"></div>
							</div>
						{/each}
					</div>
				{/if}
			</div>
		{/snippet}
		{#if hasSteps}
			<AddMachine onclose={shown?.length ? close : undefined} ondone={close} />
		{:else}
			{@render children()}
		{/if}
	</Columns>
{/if}
