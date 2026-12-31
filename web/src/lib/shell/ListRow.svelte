<!-- One row in the list column, with a link to its detail. -->
<script lang="ts">
	import type { Snippet } from 'svelte';
	import { resolve } from '$app/paths';
	import type { Path } from '$app/types';
	import { text } from '#lib/text.js';

	interface Props {
		path: Path;
		/** The part of the address after `?`. */
		query?: string;
		title: string;
		/** An ID after the title, in a lighter colour. */
		id?: string;
		/** A number at the right, for example "20 Machines". */
		count?: string;
		secondLine: string | Snippet;
		isSelected: boolean;
		/** Somebody removed the thing, so its page is not there any more. */
		isRemoved?: boolean;
	}
	let {
		path,
		query = '',
		title,
		id,
		count,
		secondLine,
		isSelected,
		isRemoved = false
	}: Props = $props();
	const rowClass =
		'group relative flex flex-wrap items-start gap-x-4 px-list-gutter py-row-y before:absolute before:inset-x-list-gutter before:top-0 before:border-t before:border-rule';
</script>

{#snippet words()}
	<!-- In a narrow window, the number goes below the words. -->
	<span class="block min-w-0 flex-1 basis-40">
		<span class="block text-row-title wrap-anywhere">
			{title}
			{#if id}
				<span class="font-normal text-text-3 lg:group-aria-[current]:text-sage">{id}</span>
			{/if}
			{#if isRemoved}<span class="font-normal text-text-3">{text.removed}</span>{/if}
		</span>
		<span class="mt-1 block text-second-line text-text-2 lg:group-aria-[current]:text-sage">
			{#if typeof secondLine === 'string'}{secondLine}{:else}{@render secondLine()}{/if}
		</span>
	</span>
	{#if count}
		<span
			class="shrink-0 text-second-line text-text-2 max-sm:mt-1 lg:group-aria-[current]:text-sage-hi"
		>
			{count}
		</span>
	{/if}
{/snippet}

{#if isRemoved}
	<div class={rowClass}>{@render words()}</div>
{:else}
	<!-- Safari does not focus a link on a click, and a row that opens must keep the focus. -->
	<a
		data-sveltekit-reset="false"
		href="{resolve(path)}{query && `?${query}`}"
		onclick={(event) => event.currentTarget.focus({ preventScroll: true })}
		aria-current={isSelected ? 'true' : undefined}
		class={[
			rowClass,
			'-outline-offset-2 duration-160 hover:bg-row-hover motion-safe:transition-colors lg:aria-[current]:bg-forest lg:aria-[current]:text-on-forest lg:aria-[current]:outline-lime lg:aria-[current]:before:hidden'
		]}
	>
		{@render words()}
	</a>
{/if}
