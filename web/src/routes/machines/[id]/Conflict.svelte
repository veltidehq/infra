<!-- Two Agents use the identity of this Machine: what Infra found, and how to join the correct one again. -->
<script lang="ts">
	import TroubleText from '#lib/shell/TroubleText.svelte';
	import { dayAndTimeInWords, text } from '#lib/text.js';

	let { since }: { since: string } = $props();
	const words = text.machine.conflict;
	const found = $derived(dayAndTimeInWords(since));
</script>

<div class="mt-5 max-w-[58ch]">
	<p><TroubleText words={words.warning} /></p>
	<p class="mt-2.5">{words.found(found.day, found.time)}</p>
	<p class="mt-2.5">{words.how}</p>
	<ol class="mt-1.5 list-decimal space-y-1 pl-6">
		{#each words.steps as { before, code, after } (before)}
			<li>
				{before}
				{#if code}<code class="font-mono text-mono-small wrap-anywhere">{code}</code>{/if}{after}
			</li>
		{/each}
	</ol>
</div>
