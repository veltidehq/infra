<!-- One row for more than 10 CVEs of a package, which opens pages of them. -->
<script lang="ts">
	import { onDestroy, tick } from 'svelte';
	import {
		type FindingGroup,
		type VulnerabilityRow as Row,
		getFindingsByVulnerability,
		refusalOf
	} from '#lib/api/client.js';
	import { browseWords, findingWords } from '#lib/finding-words.js';
	import { getSessionStatus } from '#lib/session.svelte.js';
	import Icon from '#lib/shell/Icon.svelte';
	import { Button } from '#lib/ui/button/index.js';
	import { ignoreHeldEnter } from '../settings/joining/held-enter';
	import { type Filter, questionOf } from './filter';
	import VulnerabilityRow from './VulnerabilityRow.svelte';

	interface Props {
		source: string;
		many: NonNullable<Row['many']>;
		group: FindingGroup;
		filter: Filter;
		/** The word for the state in a list of ended Findings. */
		ended: string | undefined;
		query: string;
		/** The CVE whose detail is beside the list. */
		openId: string | undefined;
		isOnHome?: boolean;
	}
	let { source, many, group, filter, ended, query, openId, isOnHome = false }: Props = $props();
	const session = getSessionStatus();
	const listId = $props.id();
	const title = $derived(`${source} · ${browseWords.collapsed(many.count, many.fixes)}`);
	const version = $derived(JSON.stringify(many));
	let isOpen = $state(false);
	let rows = $state.raw<NonNullable<Row['vulnerability']>[]>([]);
	let loaded = $state.raw({ page: 0, of: 1, version: '' });
	let isAsking = $state(false);
	let failures = $state(0);
	let list = $state<HTMLElement>();
	let isAlive = true;

	async function askForMore() {
		if (isAsking) return;
		isAsking = true;
		const asked = { page: loaded.page + 1, version: loaded.page ? loaded.version : version };
		const question = { ...questionOf(filter), group, source_package: source, page: asked.page };
		const answer = await getFindingsByVulnerability(question);
		const refusal = refusalOf(answer);
		if (refusal === 'signed_out' || refusal === 'forbidden') await session.ask();
		if (!isAlive) return;
		isAsking = false;
		if (!answer || !('data' in answer)) {
			failures += 1;
			return;
		}
		const start = rows.length;
		failures = 0;
		const found = answer.data.groups.flatMap(({ rows }) => rows);
		// The numbers can change between two pages, and then a row comes again.
		const shown = new Set(rows.map(({ id }) => id));
		const next = found.flatMap(({ vulnerability }) => vulnerability ?? []);
		rows = [...rows, ...next.filter(({ id }) => !shown.has(id))];
		loaded = { ...asked, of: answer.data.page_count };
		await tick();
		// The button can be gone, and a screen reader goes on with the new rows.
		if (start) list?.children[start]?.querySelector('a')?.focus();
	}

	function toggle() {
		isOpen = !isOpen;
		if (!isOpen || isAsking) return;
		// Other numbers came while the row was closed.
		if (loaded.version !== version) {
			rows = [];
			loaded = { page: 0, of: 1, version: '' };
		}
		if (!loaded.page) askForMore();
	}

	onDestroy(() => (isAlive = false));
</script>

<button
	type="button"
	aria-expanded={isOpen}
	aria-controls={isOpen ? listId : undefined}
	onclick={toggle}
	onkeydown={ignoreHeldEnter}
	class="relative flex w-full cursor-pointer flex-wrap items-start gap-x-4 px-list-gutter py-row-y text-left -outline-offset-2 duration-160 before:absolute before:inset-x-list-gutter before:top-0 before:border-t before:border-rule hover:bg-row-hover motion-safe:transition-[background-color]"
>
	<span class="flex min-w-0 flex-1 basis-40 items-start gap-2 text-row-title">
		<Icon name={isOpen ? 'minus' : 'plus'} class="mt-0.5 size-4 text-text-3" />
		<span class="min-w-0 wrap-anywhere">{title}</span>
	</span>
	<span class="shrink-0 text-second-line text-text-2 max-sm:mt-1">
		{browseWords.machines(many.machine_count)}
	</span>
</button>
{#if isOpen}
	<div id={listId} aria-busy={isAsking} class="pb-4">
		{#if rows.length}
			<ul role="list" bind:this={list} aria-label={title}>
				{#each rows as one (one.id)}
					<li>
						<VulnerabilityRow
							{one}
							hasSeverity={group === 'exploited'}
							{ended}
							{query}
							isSelected={one.id === openId}
							{isOnHome}
						/>
					</li>
				{/each}
			</ul>
		{:else if isAsking}
			<div aria-hidden="true" class="px-list-gutter">
				{#each { length: 3 }, row (row)}
					<div class="border-t border-rule py-row-y">
						<div class="h-5 w-48 max-w-full rounded-sm bg-chip"></div>
					</div>
				{/each}
			</div>
		{/if}
		{#if failures}
			<!-- A new element makes a screen reader say the sentence again after a try that failed. -->
			{#key failures}
				<p role="alert" class="mt-2 px-list-gutter text-clay">{browseWords.pageFailed}</p>
			{/key}
		{/if}
		{#if failures || (rows.length && loaded.page < loaded.of)}
			<div class="mt-3 px-list-gutter">
				<Button
					variant="secondary"
					size="sm"
					onclick={askForMore}
					onkeydown={ignoreHeldEnter}
					aria-disabled={isAsking}
				>
					{failures ? findingWords.tryAgain : findingWords.more}
				</Button>
			</div>
		{/if}
	</div>
{/if}
