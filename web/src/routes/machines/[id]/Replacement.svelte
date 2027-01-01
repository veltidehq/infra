<!-- The question if this new Machine is an older one that somebody installed again, with the effects of Yes and both answers. -->
<script lang="ts">
	import { onDestroy, tick, untrack } from 'svelte';
	import {
		type Answer,
		type Machine,
		continueRecord,
		declineReplacement,
		refusalOf
	} from '#lib/api/client.js';
	import { getMachineStatus } from '#lib/machines.svelte.js';
	import { riskWords } from '#lib/risk-words.js';
	import { getSessionStatus } from '#lib/session.svelte.js';
	import QuestionText from '#lib/shell/QuestionText.svelte';
	import { DETAIL_TITLE, focusTitle, isControlFocused } from '#lib/shell/titles.js';
	import { agoInWords, dayAndTimeInWords, text } from '#lib/text.js';
	import { Button } from '#lib/ui/button/index.js';
	import { ignoreHeldEnter } from '../../settings/joining/held-enter';
	import { getOpenMachine } from '../open-machine.svelte.js';

	/** The open Machine in the last list. Without a question about it, there is nothing to see here. */
	let { machine }: { machine: Machine | undefined } = $props();
	const session = getSessionStatus();
	const machines = getMachineStatus();
	const opened = getOpenMachine();
	const words = text.machine.replacement;
	let question = $state.raw<{ one: Machine; old: Machine }>();
	let box = $state<HTMLElement>();
	let failures = $state(0);
	let isSending = false;
	/** One time by itself after a lost answer. Then only a person sends Yes again. */
	let wasSentAgain = false;
	let isAlive = true;

	const effects = $derived.by(() => {
		if (!question) return [];
		const { one, old } = question;
		return [
			words.continues(old.name),
			// NOTE: only effects that are still to come.
			...(old.revoked_at === null ? [words.revokes(old.name)] : []),
			// Nobody knows here if the old Machine has one.
			riskWords.endsWithNewAgent(old.name),
			words.replacesFacts,
			...(one.name === old.name ? [] : [words.renames(one.name)]),
			words.ends(old.name)
		];
	});

	function find() {
		if (!machine || machine.revoked_at !== null || machine.conflict_since !== null)
			return undefined;
		const old = machines.latest?.find(({ id }) => id === machine.possible_replacement_of);
		return old && { one: machine, old };
	}

	$effect.pre(() => {
		const found = find();
		// A new list can come before the answer of Infra, which says itself what comes next.
		if (opened.isEnding) return;
		untrack(() => {
			if (question && !machine && opened.hasLostYes) return sendAgain();
			// Without the Machine, its page says that Infra did not find it.
			if (question && !found && machine) close(words.closed);
			else question = found;
		});
	});

	/** The question goes away, and the focus only moves when it was in the question. */
	async function close(sentence: string) {
		const hadFocus = box?.contains(document.activeElement);
		question = undefined;
		opened.hasLostYes = wasSentAgain = false;
		failures = 0;
		opened.say(sentence);
		await tick();
		if (hadFocus) focusTitle(DETAIL_TITLE);
	}

	/** The Machine left the list, so Infra possibly has the Yes. Then it answers as it did the first time. */
	function sendAgain() {
		if (wasSentAgain) return;
		wasSentAgain = true;
		answerYes();
	}

	async function send(
		request: () => Promise<Answer<true>>,
		ondone: () => Promise<void>,
		isYes: boolean
	): Promise<void> {
		if (opened.isEnding) return;
		opened.isEnding = isSending = true;
		const answer = await request();
		const refusal = refusalOf(answer);
		if (refusal === 'signed_out' || refusal === 'forbidden') await session.ask();
		// The person can open another page before the answer comes.
		if (!isAlive) return;
		if (answer && 'data' in answer) await ondone();
		else if (refusal === 'not_found') await opened.lose(id(), true);
		else if (refusal === 'replacement_not_open') await end(words.closed);
		else {
			failures += 1;
			// A person without the right did not lose an answer: Infra refused the Yes.
			if (isYes && refusal !== 'signed_out' && refusal !== 'forbidden') opened.hasLostYes = true;
		}
		if (isAlive) opened.isEnding = isSending = false;
	}

	const id = () => question?.one.id ?? '';

	async function end(sentence: string) {
		machines.closeQuestion(id());
		await close(sentence);
	}

	function answerYes() {
		if (!question) return;
		const { one, old } = question;
		send(
			() => continueRecord(one.id, old.id),
			() => opened.leave(one, old),
			true
		);
	}

	function answerNo() {
		if (!question) return;
		const { one } = question;
		send(
			() => declineReplacement(one.id),
			async () => {
				await end(words.kept(one.name));
				// Safari gives a button no focus after a click, so the question did not have it.
				if (!isControlFocused()) focusTitle(DETAIL_TITLE);
			},
			false
		);
	}

	onDestroy(() => {
		isAlive = false;
		opened.hasLostYes = false;
		if (isSending) opened.isEnding = false;
	});
</script>

{#if question}
	{const { old } = $derived(question)}
	<div bind:this={box} class="mt-5 max-w-[58ch] wrap-anywhere">
		<p><QuestionText words={text.machines.isTheNew(old.name)} /></p>
		<p class="mt-2.5">
			{words.reason(
				old.name,
				dayAndTimeInWords(old.joined_at).day,
				old.seconds_since_report === null ? undefined : agoInWords(old.seconds_since_report)
			)}
		</p>
		{#if session.canManageMachines}
			<p class="mt-2.5">{words.ifYes}</p>
			<ul class="mt-1.5 list-disc space-y-1 pl-6">
				{#each effects as effect (effect)}
					<li>{effect}</li>
				{/each}
			</ul>
			<p class="mt-2.5">{words.caution(old.name)}</p>
			<!-- A new element makes a screen reader say the sentence again after a try that failed. -->
			{#key failures}
				{#if failures}
					<p role="alert" class="mt-2.5 text-clay">{words.failed}</p>
				{/if}
			{/key}
			<div class="mt-4 flex flex-wrap gap-3">
				{#each [{ label: words.yes, answer: answerYes }, { label: words.no, answer: answerNo }] as { label, answer } (label)}
					<!-- The label of Yes is wider than a small window, so it can break. -->
					<Button
						variant="secondary"
						class="shrink py-2 text-center whitespace-normal"
						onclick={answer}
						onkeydown={ignoreHeldEnter}
						aria-disabled={opened.isEnding}
					>
						{label}
					</Button>
				{/each}
			</div>
		{:else}
			<p class="mt-2.5">{words.ask}</p>
		{/if}
	</div>
{/if}
