<!-- The frame of the settings pages. -->
<script lang="ts">
	import { MediaQuery } from 'svelte/reactivity';
	import { page } from '$app/state';
	import { getSessionStatus } from '#lib/session.svelte.js';
	import Columns from '#lib/shell/Columns.svelte';
	import ErrorPage from '#lib/shell/ErrorPage.svelte';
	import ListRow from '#lib/shell/ListRow.svelte';
	import { text } from '#lib/text.js';

	let { children } = $props();
	const session = getSessionStatus();
	const joining = { path: 'settings/joining', ...text.joining } as const;
	const personal = { path: 'settings/personal', ...text.personal } as const;

	// Without an answer about the session nobody knows the Roles, and the Server decides in all cases.
	const canManageMachines = $derived(
		!session.current || session.current.roles.includes('administrator')
	);
	const panels = $derived(canManageMachines ? [joining, personal] : [personal]);
	const isJoining = $derived(page.route.id === '/settings/joining');
	// The address /settings opens Personal.
	const open = $derived(isJoining ? joining : personal);
	const isDetailAddress = $derived(page.route.id !== '/settings');
	// Below this width, the list and the detail never show together, so no row is the open one.
	const hasTwoColumns = new MediaQuery('width >= 64rem');
</script>

{#if isJoining && !canManageMachines}
	<ErrorPage words={text.notFound} />
{:else}
	<!-- The list is here and not in a page, so that a row stays the same element when it opens. -->
	<Columns
		title={text.settings.title}
		summary={text.settings.summary}
		detailTitle={open.title}
		back={isDetailAddress
			? { path: 'settings', label: text.backTo(text.settings.title) }
			: undefined}
	>
		{#snippet list()}
			<ul>
				{#each panels as { path, title, summary } (path)}
					<li>
						<ListRow
							{path}
							{title}
							secondLine={summary}
							isSelected={hasTwoColumns.current && path === open.path}
						/>
					</li>
				{/each}
			</ul>
		{/snippet}
		{@render children()}
	</Columns>
{/if}
