<!-- The dropdown menu content, from shadcn-svelte with our tokens. -->
<script lang="ts">
	import { DropdownMenu as DropdownMenuPrimitive } from 'bits-ui';
	import { cn } from '#lib/cn.js';

	let {
		ref = $bindable(null),
		sideOffset = 4,
		align = 'start',
		class: className,
		...restProps
	}: DropdownMenuPrimitive.ContentProps = $props();
</script>

<DropdownMenuPrimitive.Portal>
	<DropdownMenuPrimitive.Content
		bind:ref
		data-slot="dropdown-menu-content"
		{sideOffset}
		{align}
		class={cn(
			'z-50 max-w-(--bits-dropdown-menu-content-available-width) min-w-52 rounded-sm border border-rule bg-popover p-1 text-second-line text-popover-foreground',
			className
		)}
		{...restProps}
	/>
</DropdownMenuPrimitive.Portal>
