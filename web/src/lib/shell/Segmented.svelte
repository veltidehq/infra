<!-- A choice between a few options, in one row. -->
<script lang="ts" generics="T extends string">
	interface Props {
		title: string;
		/** Only a screen reader gets the title. */
		isTitleHidden?: boolean;
		options: { value: T; label: string }[];
		value: T;
		onchange: (value: T) => void;
	}
	let { title, isTitleHidden = false, options, value, onchange }: Props = $props();
	const titleId = $props.id();
</script>

{#if !isTitleHidden}<h3 id={titleId} class="text-cell-heading">{title}</h3>{/if}
<div
	role="group"
	aria-labelledby={isTitleHidden ? undefined : titleId}
	aria-label={isTitleHidden ? title : undefined}
	class={[
		'inline-flex max-w-full flex-wrap gap-1 rounded-md border border-rule bg-canvas p-[3px]',
		!isTitleHidden && 'mt-3'
	]}
>
	{#each options as option (option.value)}
		<button
			type="button"
			aria-pressed={option.value === value}
			onclick={() => onchange(option.value)}
			class="min-h-7 cursor-pointer rounded-sm border border-transparent px-3.5 text-button-label text-text-2 uppercase duration-160 hover:bg-chip hover:text-text aria-pressed:bg-forest aria-pressed:text-on-forest aria-pressed:-outline-offset-2 aria-pressed:outline-lime motion-safe:transition-colors dark:aria-pressed:border-forest-2"
		>
			{option.label}
		</button>
	{/each}
</div>
