<!-- The decisions that accept the risk of a CVE now, each one with End now and its confirmation in place. -->
<script lang="ts">
	import { onDestroy, tick } from 'svelte';
	import { type Acceptance, endAcceptance } from '#lib/api/risks.js';
	import { riskInWords, riskWords } from '#lib/risk-words.js';
	import { getSessionStatus } from '#lib/session.svelte.js';
	import Confirmation from '#lib/shell/Confirmation.svelte';
	import { DETAIL_TITLE, focusTitle } from '#lib/shell/titles.js';
	import { Button } from '#lib/ui/button/index.js';
	import { ignoreHeldEnter } from '../../settings/joining/held-enter';
	import { getOpenVulnerability } from '../open-vulnerability.svelte.js';
	import { getDetail } from './vulnerability-answer.svelte.js';

	interface Props {
		/** The ID of the CVE. */
		id: string;
		/** The one that ends first is first. */
		acceptances: Acceptance[];
		/** Asks for the Machines again. */
		askAgain: () => Promise<void>;
	}
	let { id, acceptances, askAgain }: Props = $props();
	const words = riskWords.decisions;
	const session = getSessionStatus();
	const opened = getOpenVulnerability();
	const detail = getDetail();
	/** The ID of the decision whose end needs a confirmation. */
	let chosen = $state<string>();
	let isAlive = true;
	/** Cancel gives the focus back to the button, which is a new element then. */
	const buttonId = (acceptance: string) => `end-${acceptance}`;

	async function end({ id: acceptance, machine_count }: Acceptance) {
		const answer = await endAcceptance(id, acceptance);
		// Also when the person opened another tab before the answer.
		if (answer && 'data' in answer) {
			opened.onchanged(words.ended(machine_count));
			await Promise.all([detail.renew(), isAlive && askAgain()]);
		}
		return answer;
	}

	async function finish() {
		chosen = undefined;
		await tick();
		focusTitle(DETAIL_TITLE);
	}

	async function cancel(acceptance: string, hasFailed: boolean) {
		chosen = undefined;
		// Infra possibly did it, and only a new answer says so.
		if (hasFailed) {
			detail.renew();
			askAgain();
		}
		await tick();
		document.getElementById(buttonId(acceptance))?.focus();
	}

	onDestroy(() => (isAlive = false));
</script>

<h3 id="acceptances" class="mt-7 text-cell-heading">{words.title}</h3>
<!-- Safari takes the list role from a list without markers, and a screen reader then names no list. -->
<ul role="list" aria-labelledby="acceptances" class="mt-2">
	{#each acceptances as one (one.id)}
		<li class="border-t border-rule py-row-y-wide first:border-t-0">
			<p class="wrap-anywhere">{riskInWords(one)}</p>
			<p class="mt-1 text-second-line text-text-2">{words.on(one.machine_count)}</p>
			{#if session.canAcceptRisk}
				{#if chosen === one.id}
					<Confirmation
						words={{ ...words.confirmation, sentence: words.effect(one.machine_count) }}
						send={() => end(one)}
						ondone={finish}
						onrefused={() => false}
						oncancel={(hasFailed) => cancel(one.id, hasFailed)}
					/>
				{:else}
					<Button
						id={buttonId(one.id)}
						variant="secondary"
						size="sm"
						class="mt-3"
						aria-label={words.endOf(one.until)}
						onclick={() => (chosen = one.id)}
						onkeydown={ignoreHeldEnter}
					>
						{words.end}
					</Button>
				{/if}
			{/if}
		</li>
	{/each}
</ul>
