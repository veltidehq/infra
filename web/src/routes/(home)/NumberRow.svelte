<!-- A row with what it counts at the left and the number at the right. The whole row opens its list. -->
<script lang="ts">
	import type { Snippet } from 'svelte';
	import { resolve } from '$app/paths';
	import type { Link } from './links';

	interface Props {
		link: Link;
		/** The number with its thing, for example "26 Findings". */
		count: string;
		children: Snippet;
	}
	let { link, count, children }: Props = $props();
</script>

<a
	href="{resolve(link.path)}{link.query && `?${link.query}`}"
	class="-mx-3 flex flex-wrap items-center gap-x-4 gap-y-1 rounded-sm px-3 py-row-y-summary text-second-line -outline-offset-2 duration-160 hover:bg-row-hover motion-safe:transition-[background-color]"
>
	<span>{@render children()}</span>
	<span class="ml-auto font-medium">{count}</span>
</a>
