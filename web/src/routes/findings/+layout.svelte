<!-- The frame of the page Findings: what Infra does not know, the filters, and the list by CVE or by Machine. -->
<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { afterNavigate, beforeNavigate, goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import type { Path } from '$app/types';
	import { getAttentionStatus } from '#lib/attention.svelte.js';
	import { browseWords as words, findingWords } from '#lib/finding-words.js';
	import { riskWords } from '#lib/risk-words.js';
	import Columns from '#lib/shell/Columns.svelte';
	import DataLine from '#lib/shell/DataLine.svelte';
	import Pager from '#lib/shell/Pager.svelte';
	import SpokenWords from '#lib/shell/SpokenWords.svelte';
	import { PAGE_TITLE, focusTitle } from '#lib/shell/titles.js';
	import { text } from '#lib/text.js';
	import { Button } from '#lib/ui/button/index.js';
	import { vulnerabilityWords } from '#lib/vulnerability-words.js';
	import { tabOf } from './[id]/tabs';
	import AcceptedLine from './AcceptedLine.svelte';
	import { type Filter, endedOf, hasOnlyFixed, isWhole, queryOf, readFilter } from './filter';
	import Filters from './Filters.svelte';
	import { FindingsList, type Shown } from './findings-list.svelte.js';
	import MachineList from './MachineList.svelte';
	import { OpenVulnerability, setOpenVulnerability } from './open-vulnerability.svelte.js';
	import VulnerabilityList from './VulnerabilityList.svelte';

	const ASK_EVERY_MS = 60_000;
	/** A search is in the address, and Infra gets it, so long after the last key. */
	const SEARCH_PAUSE_MS = 300;

	let { children } = $props();
	const findings = new FindingsList();
	const attention = getAttentionStatus();
	const opened = new OpenVulnerability((sentence) => {
		say(sentence);
		findings.renew();
		attention.askAtOnce();
	});
	setOpenVulnerability(opened);
	/** What the fields show. The address gets a search some time later. */
	let filter = $state.raw(readFilter(page.url.searchParams));
	let said = $state({ words: '', count: 0 });
	let searchTimer: ReturnType<typeof setTimeout> | undefined;

	const shown = $derived(findings.shown);
	/** The newest answer to the same question, which gives the numbers. */
	const newest = $derived((findings.latest ?? shown)?.answer);
	/** For the filters and the numbers of the whole install, which also stay beside a failure. */
	const known = $derived(findings.last?.answer);
	const openId = $derived(page.params.id);
	const tab = $derived(tabOf(page.route.id));
	/** With the open tab, so that a filter or another page of the list does not close it. */
	const path = $derived<Path>(openId ? `findings/${openId}${tab}` : 'findings');
	const query = $derived(queryOf(filter));
	/** Without an answer about any Machine, a zero would look good. */
	const hasNumbers = ({ counts, machines }: Shown['answer']) =>
		counts.vulnerabilities > 0 || machines.all > machines.not_assessed + machines.waiting;
	const isKnown = $derived(newest !== undefined && hasNumbers(newest));
	/** The filters stay when nothing fits them, also when a filter from an address finds no Machine with an answer. */
	const hasFilters = $derived(
		known && (hasNumbers(known) || (known.machines.all > 0 && !isWhole(filter)))
	);
	/** The filter that nothing fits. NOTE: not the one of the fields, for which Infra possibly did not answer yet. */
	const unfit = $derived(
		shown?.answer.row_count === 0 && !isWhole(shown.filter) ? shown.filter : undefined
	);
	const haveEnded = $derived(shown !== undefined && endedOf(shown.filter) !== undefined);
	/** The Main List is empty only because somebody accepted all of it, and no number may make this look good. */
	const areAllAccepted = $derived(
		shown !== undefined && isWhole(shown.filter) && !newest?.row_count && newest?.accepted_count
	);
	const summary = $derived(
		isKnown && newest && !areAllAccepted
			? shown?.filter.state === 'accepted'
				? riskWords.list.numbers(newest.counts)
				: words.numbers(newest.counts, haveEnded)
			: words.summary
	);

	/** Opens the list of the filter, and says its number when a person asked for it. */
	async function open(isSaid: boolean) {
		const before = shown?.filter;
		const isNewPage =
			before &&
			filter.page !== before.page &&
			queryOf({ ...filter, page: 1 }) === queryOf({ ...before, page: 1 });
		const focused = document.activeElement;
		const answer = await findings.open(filter);
		if (answer && isSaid) say(isNewPage ? pageInWords(answer) : countInWords(answer));
		await tick();
		// The control with the focus went away.
		if (focused && !focused.isConnected && document.activeElement === document.body)
			focusTitle(PAGE_TITLE);
	}

	function countInWords({ by, answer: { counts } }: Shown): string {
		return by === 'cve'
			? words.vulnerabilities(counts.vulnerabilities)
			: words.machines(counts.machines);
	}

	const pageInWords = ({ answer: { page, page_count } }: Shown) =>
		words.pager.page(page, page_count);

	function say(sentence: string) {
		said = { words: sentence, count: said.count + 1 };
	}

	function changeFilter(next: Filter, isTyping = false) {
		filter = next;
		clearTimeout(searchTimer);
		if (isTyping) searchTimer = setTimeout(() => writeAddress(true), SEARCH_PAUSE_MS);
		else writeAddress(false);
	}

	/** A search is no step of Back, and each other filter is one. */
	function writeAddress(replace: boolean) {
		goto(resolve(query ? (`${path}?${query}` as const) : path), { replace, reset: false });
		if (!findings.isOpen(filter)) open(true);
	}

	async function update() {
		findings.update();
		await tick();
		focusTitle(PAGE_TITLE);
	}

	function askAgain() {
		if (document.visibilityState === 'visible') findings.askAgain();
	}

	beforeNavigate(() => clearTimeout(searchTimer));
	afterNavigate(({ type }) => {
		// NOTE: not after a `goto`, because a person can type on before the address of the last text is there.
		if (type === 'goto') return;
		const next = readFilter(page.url.searchParams);
		if (queryOf(next) !== query) filter = next;
		if (!findings.isOpen(next)) open(type !== 'enter');
	});

	onMount(() => {
		if (!findings.isOpen(filter)) open(false);
		const timer = setInterval(askAgain, ASK_EVERY_MS);
		return () => {
			clearInterval(timer);
			clearTimeout(searchTimer);
			findings.stop();
		};
	});
</script>

<svelte:document onvisibilitychange={askAgain} />

<Columns
	title={words.title}
	{summary}
	detailTitle={openId
		? opened.missing === openId && tab !== '/history'
			? vulnerabilityWords.notFound
			: openId
		: words.detailTitle}
	back={openId ? { path: 'findings', query, label: text.backTo(words.title) } : undefined}
	listWidth="lg:w-list-wide"
>
	{#snippet list()}
		<SpokenWords spoken={said} />
		<DataLine hasAge />
		{#if known?.machines.not_assessed}
			<p class="px-list-gutter pb-4">{words.notAssessed(known.machines.not_assessed)}</p>
		{/if}
		{#if known?.machines.waiting}
			<p class="px-list-gutter pb-4">{words.waiting(known.machines.waiting)}</p>
		{/if}
		{#if known && hasFilters}
			<Filters {filter} systems={known.systems} {unfit} onchange={changeFilter} />
			{#if hasOnlyFixed(filter, known.systems)}
				<p class="px-list-gutter pb-4">{words.onlyWithFix}</p>
			{/if}
		{/if}
		<!-- With rows, the line has its room before it has its text, so that no row moves when something changes. -->
		<div
			class={[
				'flex flex-wrap items-center gap-x-6 gap-y-2 px-list-gutter',
				shown?.answer.row_count && '-mt-3 mb-3 py-2',
				findings.hasChanged && 'bg-chip'
			]}
		>
			<p
				data-room={shown?.answer.row_count ? words.changed : ''}
				class="grid font-medium before:invisible before:col-start-1 before:row-start-1 before:content-[attr(data-room)]"
			>
				<span role="status" class="col-start-1 row-start-1">
					{findings.hasChanged ? words.changed : ''}
				</span>
			</p>
			{#if shown?.answer.row_count}
				<Button
					variant="secondary"
					size="sm"
					class={findings.hasChanged ? 'bg-canvas' : 'invisible'}
					onclick={update}
				>
					{words.update}
				</Button>
			{/if}
		</div>
		<div aria-busy={findings.isOpening} class="pb-9">
			{#if shown?.answer.row_count}
				<p class="px-list-gutter pb-6 text-text-2">
					{words.order[haveEnded && shown.by === 'machine' ? 'ended' : shown.by]}
				</p>
				<div>
					{#if shown.by === 'cve'}
						<VulnerabilityList
							groups={shown.answer.groups}
							newest={findings.latest?.by === 'cve' ? findings.latest.answer.groups : []}
							filter={shown.filter}
							{openId}
							{path}
						/>
					{:else}
						<MachineList
							rows={shown.answer.rows}
							filter={shown.filter}
							newest={findings.latest?.by === 'machine' ? findings.latest.answer.rows : []}
						/>
					{/if}
				</div>
				{#if shown.answer.page_count > 1}
					<Pager
						place={shown.answer}
						rows={shown.by === 'cve'
							? shown.answer.groups.reduce((sum, { rows }) => sum + rows.length, 0)
							: shown.answer.rows.length}
						{path}
						queryOf={(page) => queryOf({ ...shown.filter, page })}
					/>
				{/if}
			{:else if shown && !shown.answer.machines.all}
				<p class="px-list-gutter">{words.noMachines}</p>
				<p class="mt-2 px-list-gutter">
					<a
						href={resolve('/machines')}
						class="inline-flex min-h-6 items-center rounded-sm font-medium text-forest-ink underline underline-offset-3"
					>
						{words.openMachines}
					</a>
				</p>
			{:else if shown}
				{#if isKnown && isWhole(shown.filter)}
					<p class="px-list-gutter">{areAllAccepted ? riskWords.list.onlyAccepted : words.none}</p>
				{/if}
			{:else if findings.failures}
				<div
					class="flex flex-wrap items-center gap-x-6 gap-y-3 bg-clay-wash px-list-gutter py-[18px]"
				>
					<!-- A new element makes a screen reader say the sentence again after a try that failed. -->
					{#key findings.failures}
						<p role="alert" class="min-w-0 flex-1 basis-40">{words.failed}</p>
					{/key}
					<Button
						variant="secondary"
						onclick={() => open(false)}
						aria-disabled={findings.isOpening}
					>
						{findings.isOpening ? findingWords.trying : findingWords.tryAgain}
					</Button>
				</div>
			{:else}
				<div aria-hidden="true" class="px-list-gutter">
					{#each { length: 6 }, row (row)}
						<div class="border-t border-rule py-row-y first:border-t-0">
							<div class="h-5 w-48 max-w-full rounded-sm bg-chip"></div>
							<div class="mt-1.5 h-4 w-32 rounded-sm bg-chip"></div>
						</div>
					{/each}
				</div>
			{/if}
			{#if shown && newest?.machines.all && newest.accepted_count !== null}
				<AcceptedLine count={newest.accepted_count} filter={shown.filter} {path} />
			{/if}
		</div>
	{/snippet}
	{@render children()}
</Columns>
