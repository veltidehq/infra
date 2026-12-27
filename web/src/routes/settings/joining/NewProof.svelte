<!-- The new proof to join, alone or in its command. Nobody can see it again after this. -->
<script lang="ts">
	import { onMount } from 'svelte';
	import { momentInWords, type text } from '#lib/text.js';
	import { Button } from '#lib/ui/button/index.js';

	interface Props {
		/** The text to copy, which has the proof. */
		block: string;
		/** The end date of the proof, as the API gives it. */
		end: string;
		words: typeof text.joining.created;
		ondone: () => void;
	}
	let { block, end, words, ondone }: Props = $props();
	let title: HTMLElement;
	let code: HTMLElement | undefined;
	let copy = $state<'copied' | 'failed'>();

	async function copyBlock() {
		// The message goes away first, so that a screen reader says the same one again.
		copy = undefined;
		try {
			await navigator.clipboard.writeText(block);
			copy = 'copied';
		} catch {
			// The browser does not permit it, or has no clipboard for this address.
			copy = 'failed';
			// Then a person without a pointer can copy it with the keyboard. After Done, the proof is gone.
			if (code) getSelection()?.selectAllChildren(code);
		}
	}

	onMount(() => title.focus());
</script>

<div class="mt-6 max-w-[58ch]">
	<h3 bind:this={title} tabindex="-1" class="text-cell-heading">{words.title}</h3>
	<p class="mt-2 font-medium">{words.onlyNow}</p>
	<p class="mt-1 text-text-2">{words.use(momentInWords(end))}</p>
	<code
		bind:this={code}
		class="mt-4 block rounded-sm border border-rule bg-paper px-4 py-3 font-mono text-mono-small break-all select-all"
	>
		{block}
	</code>
	<Button variant="secondary" size="sm" class="mt-3" onclick={copyBlock}>
		{copy === 'copied' ? words.copied : words.copy}
	</Button>
	<!-- The button already shows that it copied, so only a screen reader needs the word again. -->
	<p role="status" class={copy === 'failed' ? 'mt-3 text-second-line text-clay' : 'sr-only'}>
		{copy === 'copied' ? words.copied : copy === 'failed' ? words.copyFailed : ''}
	</p>
	<div class="mt-6">
		<Button onclick={ondone}>{words.done}</Button>
	</div>
</div>
