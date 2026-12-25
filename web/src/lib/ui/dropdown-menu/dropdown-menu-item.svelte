<!-- The dropdown menu item, from shadcn-svelte with our tokens. -->
<script lang="ts">
	import { DropdownMenu as DropdownMenuPrimitive } from 'bits-ui';
	import { cn } from '#lib/cn.js';

	let {
		ref = $bindable(null),
		class: className,
		...restProps
	}: DropdownMenuPrimitive.ItemProps = $props();
</script>

<DropdownMenuPrimitive.Item
	bind:ref
	data-slot="dropdown-menu-item"
	class={cn(
		'flex cursor-pointer items-center rounded-sm px-3 py-2 -outline-offset-2 select-none data-highlighted:bg-accent data-highlighted:text-accent-foreground',
		className
	)}
	{...restProps}
/>
