<!-- The entries below a title for each day. -->
<script lang="ts">
	import type { HistoryEntry } from '#lib/api/client.js';
	import { riskWords } from '#lib/risk-words.js';
	import { dayAndTimeInWords, refusalInWords, text } from '#lib/text.js';

	let { entries }: { entries: HistoryEntry[] } = $props();
	const { none, actions, people, moreCanFollow } = text.history;

	type Row = HistoryEntry & { time: string };
	// The entries are in the order of their times, so those of one day are together.
	const days = $derived.by(() => {
		const days: { day: string; rows: Row[] }[] = [];
		for (const entry of entries) {
			const { day, time } = dayAndTimeInWords(entry.occurred_at);
			const row = { ...entry, time };
			const last = days.at(-1);
			if (last?.day === day) last.rows.push(row);
			else days.push({ day, rows: [row] });
		}
		return days;
	});
</script>

{#each days as { day, rows } (day)}
	<h2 class="px-list-gutter pb-3 text-cell-heading not-first:pt-7">{day}</h2>
	<!-- Safari takes the list role from a list without markers, and a screen reader then names no list. -->
	<ul role="list" class="px-list-gutter">
		{#each rows as row (row.id)}
			<li class="border-t border-rule py-row-y-wide text-second-line text-text-2">
				<div class="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
					<p class="text-row-title text-text">{actions[row.action][row.result]}</p>
					<!-- HTML permits three digits after the second, and the API gives six. -->
					<time datetime={new Date(row.occurred_at).toISOString()}>{row.time}</time>
				</div>
				<p class="mt-1">{people[row.person]}</p>
				{#if row.accepted_risk}
					{const { vulnerability_id, until, reason } = $derived(row.accepted_risk)}
					<p class="mt-1 wrap-anywhere">{riskWords.entry(vulnerability_id, until, reason)}</p>
				{/if}
				{#if row.longest_months !== null}
					<p class="mt-1">{riskWords.limitEntry(row.longest_months)}</p>
				{/if}
				{#if row.refusal !== null}
					<p class="mt-1">{refusalInWords(row.refusal)}</p>
				{/if}
				{#if row.is_limit_reached}
					<p class="mt-1">{moreCanFollow}</p>
				{/if}
			</li>
		{/each}
	</ul>
{:else}
	<p class="px-list-gutter">{none}</p>
{/each}
