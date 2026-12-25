<!-- The page for each error of the router. -->
<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import { PAGE_TITLE } from '#lib/shell/titles.js';
	import { text } from '#lib/text.js';

	const words = $derived(page.status === 404 ? text.notFound : text.pageFailed);
</script>

<svelte:head>
	<title>{text.documentTitle(words.documentTitle)}</title>
</svelte:head>

<main
	id="detail"
	tabindex="-1"
	aria-labelledby={PAGE_TITLE}
	class="flex-1 px-detail-cell-x py-9 -outline-offset-2"
>
	<h1 id={PAGE_TITLE} tabindex="-1" class="text-page-title">{words.title}</h1>
	<p class="mt-3">
		<a
			href={resolve('/')}
			class="inline-flex min-h-6 items-center rounded-sm font-medium text-forest-ink underline underline-offset-3"
		>
			{text.goToHome}
		</a>
	</p>
</main>
