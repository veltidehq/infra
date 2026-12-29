<!-- One row in the list column, with a link to its detail. -->
<script lang="ts">
	import type { Snippet } from 'svelte';
	import { resolve } from '$app/paths';
	import type { Path } from '$app/types';

	interface Props {
		path: Path;
		/** The part of the address after `?`. */
		query?: string;
		title: string;
		secondLine: string | Snippet;
		isSelected: boolean;
	}
	let { path, query = '', title, secondLine, isSelected }: Props = $props();
</script>

<!-- Safari does not focus a link on a click, and a row that opens must keep the focus. -->
<a
	data-sveltekit-reset="false"
	href="{resolve(path)}{query && `?${query}`}"
	onclick={(event) => event.currentTarget.focus({ preventScroll: true })}
	aria-current={isSelected ? 'true' : undefined}
	class="group relative block px-list-gutter py-row-y -outline-offset-2 duration-160 before:absolute before:inset-x-list-gutter before:top-0 before:border-t before:border-rule hover:bg-row-hover motion-safe:transition-colors lg:aria-[current]:bg-forest lg:aria-[current]:text-on-forest lg:aria-[current]:outline-lime lg:aria-[current]:before:hidden"
>
	<span class="block text-row-title wrap-anywhere">{title}</span>
	<span class="mt-1 block text-second-line text-text-2 lg:group-aria-[current]:text-sage">
		{#if typeof secondLine === 'string'}{secondLine}{:else}{@render secondLine()}{/if}
	</span>
</a>
