<!-- The filters of the list of Machines, and what it says when no Machine fits. -->
<script lang="ts">
	import { text } from '#lib/text.js';
	import { Button } from '#lib/ui/button/index.js';
	import { type Filter, STATES } from './rows';

	interface Props {
		filter: Filter;
		/** Why the list has no row. */
		empty: 'search' | 'state' | undefined;
		onchange: (filter: Filter) => void;
	}
	let { filter, empty, onchange }: Props = $props();
	const words = text.machines.filters;
	const id = $props.id();
	const fieldClass =
		'mt-2 block min-h-field w-full min-w-0 rounded-sm border border-input bg-canvas px-3 hover:border-text-3';
	let field = $state<HTMLInputElement>();

	function clear() {
		onchange({ ...filter, search: '' });
		field?.focus();
	}
</script>

<div class="grid gap-3 px-list-gutter pb-6 sm:grid-cols-2">
	<div class="min-w-0">
		<label for="{id}-state" class="block text-label">{words.state}</label>
		<select
			id="{id}-state"
			class={fieldClass}
			bind:value={() => filter.state, (state) => onchange({ ...filter, state })}
		>
			{#each STATES as state (state)}
				<option value={state}>{words.states[state]}</option>
			{/each}
		</select>
	</div>
	<div class="min-w-0">
		<label for="{id}-search" class="block text-label">{words.search}</label>
		<input
			bind:this={field}
			id="{id}-search"
			type="search"
			autocomplete="off"
			spellcheck="false"
			class={fieldClass}
			bind:value={() => filter.search, (search) => onchange({ ...filter, search })}
		/>
	</div>
</div>
{#if empty === 'search'}
	<div class="px-list-gutter pb-6">
		<p class="wrap-anywhere">{words.noMatch(filter.search.trim())}</p>
		<Button variant="secondary" size="sm" class="mt-3" onclick={clear}>{words.clear}</Button>
	</div>
{:else if empty}
	<p class="px-list-gutter pb-6">{words.noneInState}</p>
{/if}
