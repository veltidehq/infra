<!-- One row for more than 10 Findings, which opens pages of them. -->
<script lang="ts">
	import { onDestroy, tick } from 'svelte';
	import { type Answer, type Finding, type FindingPage, refusalOf } from '#lib/api/client.js';
	import { findingWords as words } from '#lib/finding-words.js';
	import { getSessionStatus } from '#lib/session.svelte.js';
	import Icon from '#lib/shell/Icon.svelte';
	import { Button } from '#lib/ui/button/index.js';
	import { ignoreHeldEnter } from '../../settings/joining/held-enter';
	import FindingRow from './FindingRow.svelte';

	interface Props {
		title: string;
		/** The page after this cursor. `null` asks for the first one. */
		ask: (cursor: string | null) => Promise<Answer<FindingPage>>;
		/** The source package for each row. */
		source?: string;
		/** The name of the Machine, together with `source`. */
		machine?: string;
	}
	let { title, ask, source, machine }: Props = $props();
	const session = getSessionStatus();
	const listId = $props.id();
	let isOpen = $state(false);
	let findings = $state.raw<Finding[]>([]);
	/** `undefined` before the first page. */
	let next = $state.raw<string | null>();
	let isAsking = $state(false);
	let failures = $state(0);
	let list = $state<HTMLElement>();
	let isAlive = true;

	async function askForMore() {
		if (isAsking) return;
		isAsking = true;
		const answer = await ask(next ?? null);
		const refusal = refusalOf(answer);
		if (refusal === 'signed_out' || refusal === 'forbidden') await session.ask();
		if (!isAlive) return;
		isAsking = false;
		if (!answer || !('data' in answer)) {
			failures += 1;
			return;
		}
		const [isFirst, start] = [next === undefined, findings.length];
		failures = 0;
		// New data can give one that is here another severity, and then it comes again.
		const shown = new Set(findings.map(({ id }) => id));
		findings = [...findings, ...answer.data.findings.filter(({ id }) => !shown.has(id))];
		next = answer.data.next_cursor;
		await tick();
		// The button can be gone, and a screen reader goes on with the new rows.
		const row = list?.children[start];
		if (!isFirst && row instanceof HTMLElement) row.focus();
	}

	function toggle() {
		isOpen = !isOpen;
		if (isOpen && next === undefined) askForMore();
	}

	onDestroy(() => (isAlive = false));
</script>

<button
	type="button"
	aria-expanded={isOpen}
	aria-controls={isOpen ? listId : undefined}
	onclick={toggle}
	onkeydown={ignoreHeldEnter}
	class="flex min-h-11 w-full cursor-pointer items-center gap-2 rounded-sm py-row-y-wide text-left text-row-title -outline-offset-2 wrap-anywhere duration-160 hover:bg-row-hover motion-safe:transition-[background-color]"
>
	<Icon name={isOpen ? 'minus' : 'plus'} class="size-4 text-text-3" />
	<span class="min-w-0">{title}</span>
</button>
{#if isOpen}
	<div id={listId} aria-busy={isAsking} class="pb-4 pl-6">
		{#if findings.length}
			<ul role="list" bind:this={list} aria-label={title}>
				{#each findings as finding (finding.id)}
					<FindingRow {finding} {source} {machine} />
				{/each}
			</ul>
		{:else if isAsking}
			<div aria-hidden="true">
				{#each { length: 3 }, row (row)}
					<div class="border-t border-rule py-row-y-wide first:border-t-0">
						<div class="h-5 w-48 max-w-full rounded-sm bg-chip"></div>
					</div>
				{/each}
			</div>
		{/if}
		{#if failures}
			<!-- A new element makes a screen reader say the sentence again after a try that failed. -->
			{#key failures}
				<p role="alert" class="mt-2 text-clay">{words.pageFailed}</p>
			{/key}
		{/if}
		{#if failures || (next && findings.length)}
			<Button
				variant="secondary"
				size="sm"
				class="mt-3"
				onclick={askForMore}
				onkeydown={ignoreHeldEnter}
				aria-disabled={isAsking}
			>
				{failures ? words.tryAgain : words.more}
			</Button>
		{/if}
	</div>
{/if}
