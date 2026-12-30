<!-- The rows of the Machines in their groups. A row keeps its place, also when somebody removes its Machine. -->
<script lang="ts">
	import { MediaQuery } from 'svelte/reactivity';
	import type { Machine } from '#lib/api/client.js';
	import { text } from '#lib/text.js';
	import MachineRow from './MachineRow.svelte';
	import type { groupsOf } from './rows';

	interface Props {
		groups: ReturnType<typeof groupsOf>;
		/** The last list by ID, which gives the text of each row. */
		newest: Map<string, Machine>;
		openId: string | undefined;
		/** The filter, which stays when a row opens. */
		query: string;
	}
	let { groups, newest, openId, query }: Props = $props();
	// Below this width, the list and the detail never show together, so no row is the open one.
	const hasTwoColumns = new MediaQuery('width >= 64rem');
</script>

{#each groups as { group, rows } (group)}
	<section class="not-first:mt-9">
		<h2 id="group-{group}" class="px-list-gutter pb-3 text-group-heading">
			{text.machines.groups[group]} <span class="text-text-3">{rows.length}</span>
		</h2>
		<!-- Safari takes the list role from a list without markers, and a screen reader then names no list. -->
		<ul role="list" aria-labelledby="group-{group}">
			{#each rows as machine (machine.id)}
				<li>
					<MachineRow
						machine={newest.get(machine.id) ?? machine}
						isRemoved={!newest.has(machine.id)}
						olderName={newest.get(newest.get(machine.id)?.possible_replacement_of ?? '')?.name}
						{query}
						isSelected={hasTwoColumns.current && machine.id === openId}
					/>
				</li>
			{/each}
		</ul>
	</section>
{/each}
