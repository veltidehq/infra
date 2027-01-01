<!-- A link to another page that looks like the button. -->
<script lang="ts">
	import type { Snippet } from 'svelte';
	import { resolve } from '$app/paths';
	import type { Path } from '$app/types';
	import { cn } from '#lib/cn.js';
	import { type ButtonVariants, buttonVariants } from './button.svelte';

	interface Props extends ButtonVariants {
		path: Path;
		/** The part of the address after `?`. */
		query?: string;
		class?: string;
		children: Snippet;
	}
	let { path, query = '', variant, size, class: className, children }: Props = $props();
</script>

<a
	data-slot="button"
	href="{resolve(path)}{query && `?${query}`}"
	class={cn(buttonVariants({ variant, size }), className)}
>
	{@render children()}
</a>
