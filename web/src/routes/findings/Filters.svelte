<!-- The order and the filters of the list of Findings, and what it says when nothing fits. -->
<script lang="ts">
	import type { FindingsByVulnerability } from '#lib/api/client.js';
	import { browseWords, findingWords, systemInWords } from '#lib/finding-words.js';
	import Segmented from '#lib/shell/Segmented.svelte';
	import { Button } from '#lib/ui/button/index.js';
	import {
		ALL,
		EXPLOITED,
		type Filter,
		LIST_STATES,
		LONGEST_SEARCH,
		NO_FILTER,
		SEVERITIES,
		changed
	} from './filter';

	interface Props {
		filter: Filter;
		/** Each system that a Machine has. */
		systems: FindingsByVulnerability['systems'];
		/** The filter that nothing fits. */
		unfit: Filter | undefined;
		/** `isTyping` when only the search changed, letter by letter. */
		onchange: (filter: Filter, isTyping?: boolean) => void;
	}
	let { filter, systems, unfit, onchange }: Props = $props();
	const words = browseWords.filters;
	const id = $props.id();
	const fieldClass =
		'mt-2 block min-h-field w-full min-w-0 rounded-sm border border-input bg-canvas px-3 hover:border-text-3';
	let stateField = $state<HTMLSelectElement>();
	let searchField = $state<HTMLInputElement>();
	const orders = [
		{ value: 'cve' as const, label: browseWords.by.cve },
		{ value: 'machine' as const, label: browseWords.by.machine }
	];
	/** Also the one of the address, when no Machine has it now. */
	const systemOptions = $derived.by(() => {
		const options = systems.map(({ id, system, release }) => ({
			id,
			label: systemInWords(system, release)
		}));
		const { system } = filter;
		if (system === ALL || systems.some(({ id }) => id === system)) return options;
		const [name = '', release = ''] = system.split('-');
		return [...options, { id: system, label: systemInWords(name, release) }];
	});

	const change = (part: Partial<Filter>) => onchange(changed(filter, part));

	function clearSearch() {
		change({ search: '' });
		searchField?.focus();
	}

	function clearAll() {
		change(NO_FILTER);
		stateField?.focus();
	}
</script>

{#snippet field(name: string, label: string)}
	<label for="{id}-{name}" class="block text-label">{label}</label>
{/snippet}

<div class="px-list-gutter pb-5">
	<Segmented
		title={browseWords.by.label}
		isTitleHidden
		options={orders}
		value={filter.by}
		onchange={(by) => change({ by })}
	/>
</div>
<div class="grid gap-3 px-list-gutter pb-6 sm:grid-cols-2">
	<div class="min-w-0">
		{@render field('state', words.state)}
		<select
			bind:this={stateField}
			id="{id}-state"
			class={fieldClass}
			bind:value={() => filter.state, (state) => change({ state })}
		>
			{#each LIST_STATES as one (one)}<option value={one}>{words.states[one]}</option>{/each}
		</select>
	</div>
	<div class="min-w-0">
		{@render field('severity', words.severity)}
		<select
			id="{id}-severity"
			class={fieldClass}
			bind:value={() => filter.severity, (severity) => change({ severity })}
		>
			<option value={ALL}>{words.all}</option>
			{#each SEVERITIES as one (one)}<option value={one}>{findingWords.groups[one]}</option>{/each}
		</select>
	</div>
	<div class="min-w-0">
		{@render field('exploited', words.exploited)}
		<select
			id="{id}-exploited"
			class={fieldClass}
			bind:value={() => filter.exploited, (exploited) => change({ exploited })}
		>
			{#each EXPLOITED as one (one)}<option value={one}>{words.exploitedOnes[one]}</option>{/each}
		</select>
	</div>
	<div class="min-w-0">
		{@render field('system', words.system)}
		<select
			id="{id}-system"
			class={fieldClass}
			bind:value={() => filter.system, (system) => change({ system })}
		>
			<option value={ALL}>{words.all}</option>
			{#each systemOptions as one (one.id)}<option value={one.id}>{one.label}</option>{/each}
		</select>
	</div>
	<div class="min-w-0 sm:col-span-2">
		{@render field('search', words.search)}
		<input
			bind:this={searchField}
			id="{id}-search"
			type="search"
			autocomplete="off"
			spellcheck="false"
			maxlength={LONGEST_SEARCH}
			class={fieldClass}
			bind:value={() => filter.search, (search) => onchange(changed(filter, { search }), true)}
		/>
	</div>
</div>
{#if filter.group}
	<div class="flex flex-wrap items-center gap-x-4 gap-y-2 px-list-gutter pb-6">
		<p>{words.onlyGroup(filter.group)}</p>
		<Button variant="secondary" size="sm" onclick={() => change({})}>{words.allGroups}</Button>
	</div>
{/if}
{#if unfit}
	<div class="px-list-gutter pb-6">
		{#if unfit.search.trim()}
			<p class="wrap-anywhere">{words.noMatch(unfit.search.trim())}</p>
			<Button variant="secondary" size="sm" class="mt-3" onclick={clearSearch}>
				{words.clearSearch}
			</Button>
		{:else}
			<p>{words.noneFits}</p>
			<Button variant="secondary" size="sm" class="mt-3" onclick={clearAll}>{words.clear}</Button>
		{/if}
	</div>
{/if}
