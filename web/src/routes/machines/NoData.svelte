<!-- Says above the Machines that Infra has no Vulnerability Data, because missing data must never look good. -->
<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { resolve } from '$app/paths';
	import { getVulnerabilityData, refusalOf } from '#lib/api/client.js';
	import { dataWords as words } from '#lib/data-words.js';
	import { getSessionStatus } from '#lib/session.svelte.js';
	import SpokenWords from '#lib/shell/SpokenWords.svelte';
	import TroubleText from '#lib/shell/TroubleText.svelte';
	import { PAGE_TITLE, focusTitle } from '#lib/shell/titles.js';

	const ASK_EVERY_MS = 4000;

	const session = getSessionStatus();
	/** `unknown` until Infra answers, and then the page says nothing. */
	let known = $state<'unknown' | 'missing' | 'arrived' | 'there'>('unknown');
	let line = $state<HTMLElement>();
	let isAsking = false;
	let isAlive = true;

	async function ask() {
		if (isAsking || known === 'there' || known === 'arrived') return;
		isAsking = true;
		const answer = await getVulnerabilityData();
		const refusal = refusalOf(answer);
		if (refusal === 'signed_out' || refusal === 'forbidden') await session.ask();
		isAsking = false;
		if (!isAlive || !answer || !('data' in answer)) return;
		if (!answer.data.active) {
			known = 'missing';
			return;
		}
		const hadFocus = line?.contains(document.activeElement);
		known = known === 'missing' ? 'arrived' : 'there';
		await tick();
		// The link went away.
		if (hadFocus) focusTitle(PAGE_TITLE);
	}

	function askAgain() {
		if (document.visibilityState === 'visible') ask();
	}

	onMount(() => {
		ask();
		const timer = setInterval(askAgain, ASK_EVERY_MS);
		return () => {
			clearInterval(timer);
			isAlive = false;
		};
	});
</script>

<svelte:document onvisibilitychange={askAgain} />

<SpokenWords spoken={{ words: known === 'arrived' ? words.arrived : '', count: 0 }} />
{#if known === 'missing' || known === 'arrived'}
	<div bind:this={line} class="mb-5 grid px-list-gutter">
		<!-- The first words keep their room, so that no row moves when the data arrives. -->
		<div class={['col-start-1 row-start-1', known === 'arrived' && 'invisible']}>
			<p><TroubleText words={words.missing} /></p>
			{#if session.canManageMachines}
				<a
					href={resolve('/settings/vulnerability-data')}
					class="mt-1 inline-flex min-h-6 items-center rounded-sm font-medium text-forest-ink underline underline-offset-3"
				>
					{words.open}
				</a>
			{:else}
				<p class="mt-1 text-text-2">{words.ask}</p>
			{/if}
		</div>
		{#if known === 'arrived'}
			<p class="col-start-1 row-start-1">{words.arrived}</p>
		{/if}
	</div>
{/if}
