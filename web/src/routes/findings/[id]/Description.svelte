<!-- What a CVE is, in the words of the NVD or of a vendor. It never keeps the other facts waiting. -->
<script lang="ts">
	import { onMount, tick } from 'svelte';
	import {
		type VulnerabilityDescription,
		getVulnerabilityDescription,
		refusalOf
	} from '#lib/api/client.js';
	import { getSessionStatus } from '#lib/session.svelte.js';
	import { DETAIL_TITLE, focusTitle } from '#lib/shell/titles.js';
	import { Button } from '#lib/ui/button/index.js';
	import { vulnerabilityWords } from '#lib/vulnerability-words.js';
	import { startOf } from './description';
	import Failure from './Failure.svelte';

	let { id }: { id: string } = $props();
	const words = vulnerabilityWords.description;
	const session = getSessionStatus();
	const textId = $props.id();
	let data = $state.raw<VulnerabilityDescription>();
	let isAsking = $state(false);
	let failures = $state(0);
	let isOpen = $state(false);
	let box = $state<HTMLElement>();
	let isAlive = true;
	const one = $derived(data?.description);
	/** `undefined` when the text is short. */
	const start = $derived(one ? startOf(one.text) : undefined);

	async function ask() {
		if (isAsking) return;
		isAsking = true;
		const answer = await getVulnerabilityDescription(id);
		const refusal = refusalOf(answer);
		if (refusal === 'signed_out' || refusal === 'forbidden') await session.ask();
		if (!isAlive) return;
		isAsking = false;
		const hadFocus = box?.contains(document.activeElement);
		if (answer && 'data' in answer) data = answer.data;
		// No data can describe an ID with other signs.
		else if (refusal === 'not_found') data = { description: null };
		else failures += 1;
		await tick();
		// The control with the focus went away.
		if (hadFocus && document.activeElement === document.body) focusTitle(DETAIL_TITLE);
	}

	onMount(() => {
		ask();
		return () => (isAlive = false);
	});
</script>

<div bind:this={box} aria-busy={isAsking && !data}>
	{#if one}
		<p id={textId} class="mt-4 max-w-[70ch] whitespace-pre-line wrap-anywhere">
			{isOpen || start === undefined ? one.text : start}
		</p>
		<p class="mt-2 text-second-line text-text-2">{words.from(one.source, one.is_shortened)}</p>
		{#if start !== undefined}
			<Button
				variant="secondary"
				size="sm"
				class="mt-3"
				aria-expanded={isOpen}
				aria-controls={textId}
				onclick={() => (isOpen = !isOpen)}
			>
				{isOpen ? words.showLess : words.showAll}
			</Button>
		{/if}
	{:else if data}
		<p class="mt-4 text-text-2">{words.none}</p>
	{:else if failures}
		<Failure words={words.failed} {failures} {isAsking} {ask} />
	{:else}
		<div aria-hidden="true" class="mt-4 space-y-2">
			{#each { length: 3 }, row (row)}<div class="h-4 rounded-sm bg-chip"></div>{/each}
		</div>
	{/if}
</div>
