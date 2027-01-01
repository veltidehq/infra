<!-- Says above a list that Infra has no Vulnerability Data, or only old data, because missing data must never look good. -->
<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { resolve } from '$app/paths';
	import { type VulnerabilityData, getVulnerabilityData, refusalOf } from '#lib/api/client.js';
	import { dataWords as words } from '#lib/data-words.js';
	import { getSessionStatus } from '#lib/session.svelte.js';
	import SpokenWords from './SpokenWords.svelte';
	import StaleText from './StaleText.svelte';
	import TroubleText from './TroubleText.svelte';
	import { PAGE_TITLE, focusTitle } from './titles.js';

	const ASK_EVERY_MS = 4000;
	/** With data, only its age can change. */
	const ASK_FOR_AGE_MS = 60_000;

	interface Props {
		/** The page also says the age of old data. */
		hasAge?: boolean;
		/** The page says itself what to do without data. */
		hasOwnStep?: boolean;
		/** Gets each useful answer, so that the page does not ask a second time. */
		onanswer?: (active: VulnerabilityData['active']) => void;
	}
	let { hasAge = false, hasOwnStep = false, onanswer }: Props = $props();

	const session = getSessionStatus();
	/** `unknown` until Infra answers, and then the page says nothing. */
	let known = $state<'unknown' | 'missing' | 'arrived' | 'there'>('unknown');
	let line = $state<HTMLElement>();
	/** Seconds since the publication of old data. */
	let oldSince = $state<number>();
	let askedAt = 0;
	let isAsking = false;
	let isAlive = true;

	async function ask() {
		const hasData = known === 'there' || known === 'arrived';
		if (isAsking || (hasData && (!hasAge || Date.now() - askedAt < ASK_FOR_AGE_MS))) return;
		isAsking = true;
		askedAt = Date.now();
		const answer = await getVulnerabilityData();
		const refusal = refusalOf(answer);
		if (refusal === 'signed_out' || refusal === 'forbidden') await session.ask();
		isAsking = false;
		if (!isAlive || !answer || !('data' in answer)) return;
		const { active } = answer.data;
		onanswer?.(active);
		oldSince = active?.is_old ? active.seconds_since_publication : undefined;
		if (!active) {
			known = 'missing';
			return;
		}
		const hadFocus = line?.contains(document.activeElement);
		known = known === 'missing' || known === 'arrived' ? 'arrived' : 'there';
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
			{#if session.canManageMachines && !hasOwnStep}
				<a
					href={resolve('/settings/vulnerability-data')}
					class="mt-1 inline-flex min-h-6 items-center rounded-sm font-medium text-forest-ink underline underline-offset-3"
				>
					{words.open}
				</a>
			{:else if !hasOwnStep}
				<p class="mt-1 text-text-2">{words.ask}</p>
			{/if}
		</div>
		{#if known === 'arrived'}
			<p class="col-start-1 row-start-1">{words.arrived}</p>
		{/if}
	</div>
{/if}
{#if hasAge && oldSince !== undefined}
	<p class="mb-5 px-list-gutter"><StaleText words={words.old(oldSince)} /></p>
{/if}
