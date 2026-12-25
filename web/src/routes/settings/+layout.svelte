<!-- The frame of the settings pages. -->
<script lang="ts">
	import { MediaQuery } from 'svelte/reactivity';
	import { page } from '$app/state';
	import Columns from '#lib/shell/Columns.svelte';
	import ListRow from '#lib/shell/ListRow.svelte';
	import { text } from '#lib/text.js';

	let { children } = $props();
	const isDetailAddress = $derived(page.route.id !== '/settings');
	// Below this width, the list and the detail never show together, so no row is the open one.
	const hasTwoColumns = new MediaQuery('width >= 64rem');
	const { title, summary } = text.personal;
</script>

<!-- The list is here and not in a page, so that a row stays the same element when it opens. -->
<Columns
	title={text.settings.title}
	summary={text.settings.summary}
	detailTitle={title}
	back={isDetailAddress ? { path: 'settings', label: text.backTo(text.settings.title) } : undefined}
>
	{#snippet list()}
		<ul>
			<li>
				<ListRow
					path="settings/personal"
					{title}
					secondLine={summary}
					isSelected={hasTwoColumns.current}
				/>
			</li>
		</ul>
	{/snippet}
	{@render children()}
</Columns>
