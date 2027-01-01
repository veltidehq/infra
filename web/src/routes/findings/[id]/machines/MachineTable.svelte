<!-- The table of the Machines, which its headers sort. An open table moves only when a person sorts or updates it. -->
<script lang="ts">
	import { tick, untrack } from 'svelte';
	import { resolve } from '$app/paths';
	import type { AffectedMachine } from '#lib/api/client.js';
	import { findingWords, systemInWords } from '#lib/finding-words.js';
	import { restartInWords, restartWords } from '#lib/restart-words.js';
	import { returnedInWords } from '#lib/risk-words.js';
	import Icon from '#lib/shell/Icon.svelte';
	import RiskText from '#lib/shell/RiskText.svelte';
	import StatusChip from '#lib/shell/StatusChip.svelte';
	import { DETAIL_TITLE, focusTitle } from '#lib/shell/titles.js';
	import { chipInWords, hasEnded, noteInWords, stateIcons } from '#lib/state-words.js';
	import { text } from '#lib/text.js';
	import { Button } from '#lib/ui/button/index.js';
	import { offeredInWords, vulnerabilityWords } from '#lib/vulnerability-words.js';
	import { queryOfAffected } from '../../../machines/[id]/findings/choice';
	import { COLUMNS, type Column, FIRST_ORDER, hasOthers, sorted, versionsOf } from './table';

	let { id, latest }: { id: string; latest: AffectedMachine[] } = $props();
	const words = vulnerabilityWords.machines;
	let order = $state.raw(FIRST_ORDER);
	let shown = $state.raw(untrack(() => sorted(latest, order)));
	/** The new values in the old places. A Machine that left keeps its last ones until the update. */
	$effect.pre(() => {
		const newest = new Map(latest.map((one) => [one.id, one]));
		shown = untrack(() => shown).map((one) => newest.get(one.id) ?? one);
	});
	const hasChanged = $derived(hasOthers(shown, latest));

	function sortBy(column: Column) {
		order = { column, isDescending: order.column === column && !order.isDescending };
		shown = sorted(shown, order);
	}

	async function update() {
		shown = sorted(latest, order);
		await tick();
		focusTitle(DETAIL_TITLE);
	}

	/** A browser leaves a header as it is when the box shows a part of it. NOTE: not for a click, which would miss it then. */
	function show({ currentTarget }: FocusEvent & { currentTarget: HTMLElement }) {
		if (currentTarget.matches(':focus-visible'))
			currentTarget.scrollIntoView({ block: 'nearest', inline: 'nearest' });
	}

	const directionOf = (column: Column) => {
		if (order.column !== column) return undefined;
		return order.isDescending ? 'descending' : 'ascending';
	};
</script>

<!-- The line has its room before it has its text, so that the table does not move. -->
<div
	class={[
		'mt-3 flex min-h-12 flex-wrap items-center gap-x-6 gap-y-2',
		hasChanged && 'bg-chip px-4'
	]}
>
	<p role="status" class="font-medium">{hasChanged ? words.changed : ''}</p>
	{#if hasChanged}
		<Button variant="secondary" size="sm" class="bg-canvas" onclick={update}>{words.update}</Button>
	{/if}
</div>
<!-- NOTE: the box can get the focus, because without a mouse only the arrow keys scroll it. -->
<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
<div
	role="region"
	aria-label={words.table(id)}
	tabindex="0"
	class="mt-1 max-h-[70vh] overflow-auto rounded-sm border border-rule -outline-offset-2"
>
	<table
		aria-label={words.table(id)}
		class="w-full min-w-[37rem] table-fixed bg-canvas text-left text-second-line"
	>
		<thead class="sticky top-0 z-1 bg-paper text-meta text-text-2">
			<tr>
				{#each COLUMNS as column (column)}
					{const direction = $derived(directionOf(column))}
					<!-- What must restart needs more room than the other cells. -->
					<th
						scope="col"
						aria-sort={direction}
						class={['p-0 font-medium', column === 'state' && 'w-[30%]']}
					>
						<button
							type="button"
							onclick={() => sortBy(column)}
							onfocus={show}
							class="flex min-h-9 w-full cursor-pointer items-center gap-1 px-3 py-2 text-left -outline-offset-2 hover:bg-chip"
						>
							{words.columns[column]}
							<Icon
								name={direction === 'descending' ? 'down' : 'up'}
								class={['size-3.5', !direction && 'invisible'].filter(Boolean).join(' ')}
							/>
						</button>
					</th>
				{/each}
			</tr>
		</thead>
		<tbody>
			{#each shown as row (row.id)}
				{const versions = $derived(versionsOf(row.installed))}
				{const note = $derived(noteInWords(row, row.name))}
				{const isEnded = $derived(hasEnded(row.state))}
				{const query = $derived(queryOfAffected(row))}
				<tr class="border-t border-rule align-top wrap-anywhere">
					<th scope="row" class="px-3 py-table-cell-y font-medium">
						{#if row.is_removed}
							{row.name} <span class="font-normal text-text-3">{text.removed}</span>
						{:else}
							<a
								href="{resolve(`machines/${row.id}/findings`)}{query && `?${query}`}"
								class="inline-flex min-h-6 items-center rounded-sm text-forest-ink underline underline-offset-3"
							>
								{row.name}
							</a>
						{/if}
						{#if row.system !== null && row.release !== null}
							<span class="mt-1 block text-meta font-normal text-text-2">
								{systemInWords(row.system, row.release)}
							</span>
						{/if}
					</th>
					<td class="px-3 py-table-cell-y">
						<StatusChip icon={stateIcons[row.state]} words={chipInWords(row)} />
						{#each [row.restart && restartInWords(row.restart), note] as sentence, place (place)}
							{#if sentence}
								<span class="mt-1.5 block text-meta text-text-2">{sentence}</span>
							{/if}
						{/each}
						{#if row.accepted_risk}
							<span class="mt-1.5 flex flex-wrap items-center gap-1.5 text-meta text-text-2">
								<RiskText risk={row.accepted_risk} />
							</span>
						{/if}
						{#if row.returned_risk}
							<span class="mt-1.5 block text-meta text-text-2">
								{returnedInWords(row.returned_risk)}
							</span>
						{/if}
					</td>
					<td class="px-3 py-table-cell-y">
						{#if isEnded && versions.length}
							<span class="block text-meta text-text-2">{words.before}</span>
						{/if}
						{#each versions as { version, packages } (version)}
							<span class="block not-first:mt-2">
								<span class="font-mono text-mono-small">{version}</span>
								{#if versions.length > 1}
									<span class="block text-meta text-text-2">{packages.join(', ')}</span>
								{/if}
							</span>
						{/each}
						{#if row.removed_packages.length}
							<span class="block text-meta text-text-2">
								{findingWords.removedPackages}
								{row.removed_packages.map(({ name }) => name).join(', ')}
							</span>
						{/if}
						{#if row.old_versions.length}
							<span class="mt-2 block text-meta text-text-2">
								{restartWords.stillInUse}
								<span class="font-mono text-mono-small">{row.old_versions.join(', ')}</span>
							</span>
						{/if}
					</td>
					<td class="px-3 py-table-cell-y">
						{#each row.offered_versions ?? [] as version (version)}
							<span class="block font-mono text-mono-small">{version}</span>
						{:else}
							<span class="text-text-2">{offeredInWords(row)}</span>
						{/each}
					</td>
					<td class="px-3 py-table-cell-y">
						{#if row.fix}
							{row.restart ? words.installedFix : findingWords.fixes[row.fix]}
						{:else}
							<span class="text-text-2">{words.notNeeded}</span>
						{/if}
					</td>
				</tr>
			{/each}
		</tbody>
	</table>
</div>
