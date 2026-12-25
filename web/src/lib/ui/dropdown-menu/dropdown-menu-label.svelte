<!-- The dropdown menu label, from shadcn-svelte with our tokens. -->
<script lang="ts">
	import type { HTMLAttributes } from 'svelte/elements';
	import { cn, type WithElementRef } from '#lib/cn.js';

	let {
		ref = $bindable(null),
		class: className,
		children,
		...restProps
	}: WithElementRef<HTMLAttributes<HTMLDivElement>> = $props();
</script>

<div
	bind:this={ref}
	data-slot="dropdown-menu-label"
	class={cn('px-3 py-2 text-meta text-muted-foreground', className)}
	{...restProps}
>
	{@render children?.()}
</div>
