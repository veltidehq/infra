<!-- Each saved change of a CVE below a title for each day, the newest first. It is read one time, so it never moves. -->
<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { resolve } from '$app/paths';
	import { type VulnerabilityChange, getVulnerabilityChanges, refusalOf } from '#lib/api/client.js';
	import { findingWords } from '#lib/finding-words.js';
	import { getSessionStatus } from '#lib/session.svelte.js';
	import StatusChip from '#lib/shell/StatusChip.svelte';
	import { DETAIL_TITLE, focusTitle } from '#lib/shell/titles.js';
	import { cameBack, hasEnded, stateIcons } from '#lib/state-words.js';
	import { dayAndTimeInWords, text } from '#lib/text.js';
	import { Button } from '#lib/ui/button/index.js';
	import { vulnerabilityWords } from '#lib/vulnerability-words.js';
	import { ignoreHeldEnter } from '../../../settings/joining/held-enter';
	import Failure from '../Failure.svelte';
	import Skeleton from '../Skeleton.svelte';

	let { id }: { id: string } = $props();
	const words = vulnerabilityWords.history;
	const session = getSessionStatus();
	let changes = $state.raw<VulnerabilityChange[]>();
	let next = $state.raw<string | null>(null);
	let isAsking = $state(false);
	let failures = $state(0);
	let box = $state<HTMLElement>();
	let isAlive = true;

	const isBack = ({ old_state, new_state }: VulnerabilityChange) =>
		old_state !== null && hasEnded(old_state) && new_state !== null && !hasEnded(new_state);

	type Row = VulnerabilityChange & { time: string };
	// The changes are in the order of their times, so those of one day are together.
	const days = $derived.by(() => {
		const days: { day: string; rows: Row[] }[] = [];
		for (const change of changes ?? []) {
			const { day, time } = dayAndTimeInWords(change.changed_at);
			const row = { ...change, time };
			const last = days.at(-1);
			if (last?.day === day) last.rows.push(row);
			else days.push({ day, rows: [row] });
		}
		return days;
	});

	async function ask() {
		if (isAsking) return;
		isAsking = true;
		const answer = await getVulnerabilityChanges(id, next);
		const refusal = refusalOf(answer);
		if (refusal === 'signed_out' || refusal === 'forbidden') await session.ask();
		if (!isAlive) return;
		isAsking = false;
		const hadFocus = box?.contains(document.activeElement);
		const start = changes?.length ?? 0;
		if (answer && 'data' in answer) {
			failures = 0;
			changes = [...(changes ?? []), ...answer.data.changes];
			next = answer.data.next_cursor;
		} else if (refusal === 'not_found') changes = [];
		else failures += 1;
		await tick();
		if (!hadFocus || failures) return;
		// The button can be gone, and a screen reader goes on with the new rows.
		if (start) box?.querySelectorAll('li')[start]?.focus();
		else focusTitle(DETAIL_TITLE);
	}

	onMount(() => {
		ask();
		return () => (isAlive = false);
	});
</script>

<div bind:this={box} aria-busy={isAsking}>
	{#if changes?.length}
		<p class="mt-6 max-w-[70ch] text-text-2">{words.explanation}</p>
		{#each days as { day, rows } (day)}
			<h3 class="mt-7 pb-2 text-cell-heading">{day}</h3>
			<!-- Safari takes the list role from a list without markers, and a screen reader then names no list. -->
			<ul role="list" aria-label={day}>
				{#each rows as row (row.id)}
					<!-- A show of more rows gives the focus to the first new one. -->
					<li tabindex="-1" class="border-t border-rule py-row-y-wide text-second-line text-text-2">
						<div class="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
							<p class="min-w-0 text-row-title text-text wrap-anywhere">
								{#if row.is_machine_removed}
									{row.machine_name}
									<span class="font-normal text-text-3">{text.removed}</span>
								{:else}
									<a
										href={resolve(`machines/${row.machine_id}/findings`)}
										class="inline-flex min-h-6 items-center rounded-sm text-forest-ink underline underline-offset-3"
									>
										{row.machine_name}
									</a>
								{/if}
							</p>
							<!-- HTML permits three digits after the second, and the API gives six. -->
							<time datetime={new Date(row.changed_at).toISOString()}>{row.time}</time>
						</div>
						<p class="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1.5">
							{#if row.new_state === null}
								<StatusChip icon="minus" words={words.gone} />
							{:else if row.new_state !== row.old_state}
								<StatusChip icon={stateIcons[row.new_state]} words={words.states[row.new_state]} />
								{#if isBack(row)}<span>{cameBack}</span>{/if}
							{/if}
							{#if words.values(row)}<span class="wrap-anywhere">{words.values(row)}</span>{/if}
							<span class="wrap-anywhere">{row.source_package}</span>
							<span>{words.cause(row)}</span>
						</p>
					</li>
				{/each}
			</ul>
		{/each}
		{#if failures}
			<!-- A new element makes a screen reader say the sentence again after a try that failed. -->
			{#key failures}
				<p role="alert" class="mt-3 text-clay">{words.moreFailed}</p>
			{/key}
		{/if}
		{#if next !== null}
			<Button
				variant="secondary"
				class="mt-4"
				onclick={ask}
				onkeydown={ignoreHeldEnter}
				aria-disabled={isAsking}
			>
				{failures ? findingWords.tryAgain : words.more}
			</Button>
		{/if}
	{:else if changes}
		<p class="mt-6 max-w-[58ch] text-text-2">{words.none}</p>
	{:else if failures}
		<Failure words={words.failed} {failures} {isAsking} {ask} />
	{:else}
		<Skeleton rows={5} />
	{/if}
</div>
