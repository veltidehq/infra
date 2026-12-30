<!-- The tabs of a detail: links with their own address. A count is a part of the name, for example "Findings, 2,317". -->
<script lang="ts">
	import { resolve } from '$app/paths';
	import type { Path } from '$app/types';

	interface Props {
		label: string;
		tabs: { path: Path; name: string; count?: string; isOpen: boolean }[];
		/** The part of each address after `?`. */
		query?: string;
	}
	let { label, tabs, query = '' }: Props = $props();
</script>

<!-- The row goes over the whole width of the detail, and it breaks in a narrow window. -->
<nav aria-label={label} class="-mx-detail-cell-x mt-6 flex flex-wrap border-y border-rule">
	{#each tabs as { path, name, count, isOpen } (path)}
		<!-- Safari does not focus a link on a click, and a tab that opens must keep the focus. -->
		<a
			data-sveltekit-reset="false"
			href="{resolve(path)}{query && `?${query}`}"
			onclick={(event) => event.currentTarget.focus({ preventScroll: true })}
			aria-label={count === undefined ? undefined : `${name}, ${count}`}
			aria-current={isOpen ? 'page' : undefined}
			class="group flex min-h-tab items-center border border-transparent px-4 -outline-offset-2 duration-160 hover:bg-paper aria-[current]:bg-forest aria-[current]:text-on-forest aria-[current]:outline-lime motion-safe:transition-[background-color] sm:px-[26px] dark:aria-[current]:border-forest-2"
		>
			{name}
			{#if count !== undefined}
				<span class="ml-2 text-text-3 group-aria-[current]:text-sage">{count}</span>
			{/if}
		</a>
	{/each}
</nav>
