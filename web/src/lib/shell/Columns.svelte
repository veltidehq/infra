<!-- The list column and the detail column of a page. -->
<script lang="ts">
	import type { Snippet } from 'svelte';
	import { resolve } from '$app/paths';
	import type { Path } from '$app/types';
	import { text } from '#lib/text.js';
	import Icon from './Icon.svelte';
	import { DETAIL_TITLE, PAGE_TITLE } from './titles.js';

	interface Props {
		title: string;
		/** A snippet when a part of it is a link. */
		summary: string | Snippet;
		detailTitle: string;
		/** Only on the address of a detail: a narrow window then shows the detail in place of the list. */
		back?: { path: Path; query?: string; label: string };
		list?: Snippet;
		/** A narrow window shows the list and then the detail, also when this detail belongs to no row. */
		hasClosedRows?: boolean;
		listWidth?: 'lg:w-list' | 'lg:w-list-history' | 'lg:w-list-wide';
		children: Snippet;
	}
	let {
		title,
		summary,
		detailTitle,
		back,
		list,
		hasClosedRows = false,
		listWidth = 'lg:w-list',
		children
	}: Props = $props();
	// Without rows, no link leads to the detail, so a narrow window shows it below the summary.
	const isStacked = $derived(!back && (!list || hasClosedRows));
</script>

<svelte:head>
	<title>{back ? text.documentTitle(detailTitle, title) : text.documentTitle(title)}</title>
</svelte:head>

<div class={['flex flex-1', isStacked && 'max-lg:flex-col']}>
	<section
		id="list"
		tabindex="-1"
		aria-labelledby={PAGE_TITLE}
		data-wide-only={back ? '' : undefined}
		class={[
			'min-w-0 border-rule bg-paper -outline-offset-2 lg:shrink-0 lg:border-r',
			listWidth,
			!isStacked && 'max-lg:flex-1'
		]}
	>
		<header class="px-list-gutter pt-9 pb-6">
			<h1 id={PAGE_TITLE} tabindex="-1" class="text-page-title">{title}</h1>
			<p class="mt-2 text-text-2">
				{#if typeof summary === 'string'}{summary}{:else}{@render summary()}{/if}
			</p>
		</header>
		{@render list?.()}
	</section>
	<main
		id="detail"
		tabindex="-1"
		aria-labelledby={DETAIL_TITLE}
		data-wide-only={!back && !isStacked ? '' : undefined}
		class="min-w-0 flex-1 bg-canvas -outline-offset-2"
	>
		{#if back}
			<a
				href="{resolve(back.path)}{back.query && `?${back.query}`}"
				class="mx-detail-cell-x mt-6 inline-flex min-h-6 items-center gap-1.5 rounded-sm text-second-line text-forest-ink underline-offset-3 hover:underline lg:hidden"
			>
				<Icon name="back" class="size-4" />{back.label}
			</a>
		{/if}
		<div class="px-detail-cell-x py-detail-cell-y">
			<h2 id={DETAIL_TITLE} tabindex="-1" class="text-detail-title wrap-anywhere">{detailTitle}</h2>
			{@render children()}
		</div>
	</main>
</div>
