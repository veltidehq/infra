<!-- The button, from shadcn-svelte with our tokens. -->
<script lang="ts" module>
	import type { HTMLButtonAttributes } from 'svelte/elements';
	import { type VariantProps, tv } from 'tailwind-variants';
	import { cn, type WithElementRef } from '#lib/cn.js';

	// NOTE: `cn` merges the classes. The merge of tv does not know our type sizes and drops them.
	// `transition-colors` would also fade in the focus ring, which on lime starts almost invisible in Dark.
	export const buttonVariants = tv(
		{
			base: "inline-flex shrink-0 cursor-pointer items-center justify-center gap-2 rounded-sm px-4 text-button-label whitespace-nowrap uppercase duration-160 select-none disabled:cursor-not-allowed disabled:opacity-45 aria-disabled:cursor-not-allowed aria-disabled:opacity-45 motion-safe:transition-[background-color] [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg:not([class*='size-'])]:size-4",
			variants: {
				variant: {
					default: 'bg-primary text-primary-foreground not-disabled:hover:bg-lime-hover',
					secondary: 'bg-secondary text-secondary-foreground not-disabled:hover:bg-chip-hover'
				},
				size: { default: 'min-h-button', sm: 'min-h-button-sm' }
			},
			defaultVariants: { variant: 'default', size: 'default' }
		},
		{ twMerge: false }
	);

	export type ButtonVariants = VariantProps<typeof buttonVariants>;
	type ButtonProps = WithElementRef<HTMLButtonAttributes> & ButtonVariants;
</script>

<script lang="ts">
	let {
		class: className,
		variant = 'default',
		size = 'default',
		ref = $bindable(null),
		type = 'button',
		children,
		...restProps
	}: ButtonProps = $props();
</script>

<button
	bind:this={ref}
	data-slot="button"
	class={cn(buttonVariants({ variant, size }), className)}
	{type}
	{...restProps}
>
	{@render children?.()}
</button>
