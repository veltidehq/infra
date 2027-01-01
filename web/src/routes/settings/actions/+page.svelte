<!-- The Actions panel: the longest time for an accepted risk. -->
<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { refusalOf } from '#lib/api/client.js';
	import { changeRiskSettings, getRiskSettings } from '#lib/api/risks.js';
	import { findingWords } from '#lib/finding-words.js';
	import { riskWords } from '#lib/risk-words.js';
	import { getSessionStatus } from '#lib/session.svelte.js';
	import { DETAIL_TITLE, focusTitle } from '#lib/shell/titles.js';
	import { Button } from '#lib/ui/button/index.js';
	import { ignoreHeldEnter } from '../joining/held-enter';
	import { readMonths } from './months';

	const words = riskWords.settings;
	const session = getSessionStatus();
	const id = $props.id();
	/** The refusals that Infra sends before it saves something. Another code can come from a proxy, after that. */
	const SAVED_NOTHING = ['invalid_request', 'wrong_origin', 'signed_out', 'forbidden'];
	/** What the field has. `undefined` before the first answer. */
	let months = $state<string>();
	let isAsking = $state(false);
	let isSending = $state(false);
	let failures = $state(0);
	let problem = $state<string>();
	let failure = $state<string>();
	let saved = $state('');
	let field = $state<HTMLInputElement>();
	let isAlive = true;

	async function ask() {
		if (isAsking) return;
		isAsking = true;
		const answer = await getRiskSettings();
		const refusal = refusalOf(answer);
		if (refusal === 'signed_out' || refusal === 'forbidden') await session.ask();
		if (!isAlive) return;
		isAsking = false;
		if (!answer || !('data' in answer)) {
			failures += 1;
			return;
		}
		const hadButton = failures > 0;
		months = String(answer.data.longest_months);
		await tick();
		// "Try again" went away.
		if (hadButton && document.activeElement === document.body) focusTitle(DETAIL_TITLE);
	}

	async function submit(event: SubmitEvent) {
		event.preventDefault();
		if (isSending) return;
		// The words go away first, so that a screen reader says the same ones again.
		problem = failure = undefined;
		saved = '';
		await tick();
		const number = readMonths(months ?? '');
		if (number === undefined) {
			problem = words.problem;
			await tick();
			field?.focus();
			return;
		}
		isSending = true;
		const answer = await changeRiskSettings(number);
		const refusal = refusalOf(answer);
		// The sign-in page, or the page that does not exist, then takes the place of this one.
		if (refusal === 'signed_out' || refusal === 'forbidden') await session.ask();
		isSending = false;
		if (answer && 'data' in answer) saved = words.saved(number);
		else failure = refusal && SAVED_NOTHING.includes(refusal) ? words.refused : words.lost;
	}

	onMount(() => {
		ask();
		return () => (isAlive = false);
	});
</script>

<div aria-busy={isAsking && months === undefined} class="max-w-[58ch]">
	{#if months !== undefined}
		<!-- `novalidate`, because the browser would show a message of its own in place of our sentence. -->
		<form novalidate class="mt-6" onsubmit={submit}>
			<label for="{id}-months" class="block text-label leading-normal">{words.label}</label>
			<input
				bind:this={field}
				bind:value={months}
				id="{id}-months"
				type="text"
				inputmode="numeric"
				autocomplete="off"
				oninput={() => (saved = '')}
				onkeydown={ignoreHeldEnter}
				aria-invalid={problem ? 'true' : undefined}
				aria-describedby={problem ? `${id}-problem ${id}-effect` : `${id}-effect`}
				class="mt-2 block min-h-field w-24 rounded-sm border border-input bg-canvas px-3 hover:border-text-3 aria-invalid:border-clay"
			/>
			<!-- After Enter in the field the focus does not move, so only a live region makes a screen reader say the sentence. -->
			<div aria-live="polite">
				{#if problem}
					<p id="{id}-problem" class="mt-2 text-second-line text-clay">{problem}</p>
				{/if}
			</div>
			<p id="{id}-effect" class="mt-3 text-text-2">{words.effect}</p>
			{#if failure}
				<p role="alert" class="mt-5 rounded-sm bg-clay-wash px-5 py-4">{failure}</p>
			{/if}
			<div class="mt-6 flex flex-wrap items-center gap-3">
				<Button type="submit" onkeydown={ignoreHeldEnter} aria-disabled={isSending}>
					{isSending ? words.saving : words.save}
				</Button>
				<p role="status" class="text-second-line text-text-2">{saved}</p>
			</div>
		</form>
	{:else if failures}
		<div class="mt-5 flex flex-wrap items-center gap-x-6 gap-y-3 rounded-sm bg-clay-wash px-5 py-4">
			<!-- A new element makes a screen reader say the sentence again after a try that failed. -->
			{#key failures}
				<p role="alert" class="min-w-0 flex-1 basis-40">{words.failed}</p>
			{/key}
			<Button variant="secondary" onclick={ask} aria-disabled={isAsking}>
				{isAsking ? findingWords.trying : findingWords.tryAgain}
			</Button>
		</div>
	{:else}
		<div aria-hidden="true" class="mt-6">
			<div class="h-5 w-64 max-w-full rounded-sm bg-chip"></div>
			<div class="mt-2 h-10 w-24 rounded-sm bg-chip"></div>
		</div>
	{/if}
</div>
