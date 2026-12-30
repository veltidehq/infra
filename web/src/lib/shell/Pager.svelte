<!-- The page control below a list: which rows it shows, and links to the page before and the next one. -->
<script lang="ts">
	import { resolve } from '$app/paths';
	import type { Path } from '$app/types';
	import { browseWords } from '#lib/finding-words.js';
	import Icon from './Icon.svelte';

	interface Props {
		/** Where the page is, as the Server says it. */
		place: { page: number; page_count: number; row_count: number; first_row: number };
		/** How many rows this page has. */
		rows: number;
		path: Path;
		/** The part of the address after `?` for a page. */
		queryOf: (page: number) => string;
	}
	let { place, rows, path, queryOf }: Props = $props();
	const words = browseWords.pager;
	const links = $derived([
		{ page: place.page - 1, name: words.previous, icon: 'back' as const },
		{ page: place.page + 1, name: words.next, icon: 'next' as const }
	]);

	const linkClass =
		'inline-flex size-pager-button items-center justify-center rounded-sm border border-rule bg-canvas text-text';
</script>

<nav
	aria-label={words.label}
	class="flex flex-wrap items-center justify-between gap-x-6 gap-y-3 px-list-gutter pt-6 text-meta text-text-2"
>
	<p>
		{words.rows(place.first_row, place.first_row + rows - 1, place.row_count)} · {words.page(
			place.page,
			place.page_count
		)}
	</p>
	<p class="flex gap-2">
		{#each links as { page, name, icon } (name)}
			{#if page >= 1 && page <= place.page_count}
				{const query = $derived(queryOf(page))}
				<a
					href="{resolve(path)}{query && `?${query}`}"
					aria-label={name}
					class="{linkClass} duration-160 hover:bg-chip motion-safe:transition-[background-color]"
				>
					<Icon name={icon} class="size-4" />
				</a>
			{:else}
				<span role="link" aria-disabled="true" aria-label={name} class="{linkClass} opacity-45">
					<Icon name={icon} class="size-4" />
				</span>
			{/if}
		{/each}
	</p>
</nav>
