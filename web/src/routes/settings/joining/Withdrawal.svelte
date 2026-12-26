<!-- The confirmation of a withdrawal, in the row of its proof. -->
<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import { refusalOf, withdrawJoinProof } from '#lib/api/client.js';
	import { getSessionStatus } from '#lib/session.svelte.js';
	import { text } from '#lib/text.js';
	import { Button } from '#lib/ui/button/index.js';

	interface Props {
		id: string;
		/** The button stays busy until this ends, so that the row does not look valid again. */
		onwithdrawn: () => Promise<void>;
		ontooold: () => void;
		/** After a failure, the list on the page is possibly old. */
		oncancel: (hasFailed: boolean) => void;
	}
	let { id, onwithdrawn, ontooold, oncancel }: Props = $props();
	const session = getSessionStatus();
	const words = text.joining.withdrawal;
	let sentence: HTMLElement;
	let failures = $state(0);
	let isSending = $state(false);
	let isGone = false;
	const label = $derived(failures ? words.tryAgain : words.confirm);

	async function confirm() {
		if (isSending) return;
		isSending = true;
		const answer = await withdrawJoinProof(id);
		const refusal = refusalOf(answer);
		// The sign-in page, or the page that does not exist, then takes the place of this one.
		if (refusal === 'signed_out' || refusal === 'forbidden') await session.ask();
		// A new list without this proof closes this before the answer, and then something else can be open.
		if (isGone) return;
		if (answer && 'data' in answer) await onwithdrawn();
		else if (refusal === 'sign_in_too_old') ontooold();
		else failures += 1;
		isSending = false;
	}

	function cancel() {
		if (!isSending) oncancel(failures > 0);
	}

	function cancelWithEscape(event: KeyboardEvent) {
		// An open menu or tooltip takes the key first. It listens on the document, which gets the key before the window.
		if (event.key === 'Escape' && !event.defaultPrevented) cancel();
	}

	/** A person can still hold the key that opened this. The keyboard repeats it on the button that has the focus. */
	function ignoreHeldKey(event: KeyboardEvent) {
		// A held Tab must go on to the next button.
		if (event.repeat && event.key !== 'Tab') event.preventDefault();
	}

	onMount(() => sentence.focus());
	onDestroy(() => (isGone = true));
</script>

<svelte:window onkeydown={cancelWithEscape} />

<div class="mt-3 rounded-sm border border-rule bg-paper px-5 py-4 text-text">
	<p bind:this={sentence} tabindex="-1">{words.sentence}</p>
	<!-- A new element makes a screen reader say the sentence again after a try that failed. -->
	{#key failures}
		{#if failures}
			<p role="alert" class="mt-2 text-clay">{words.failed}</p>
		{/if}
	{/key}
	<div class="mt-4 flex flex-wrap gap-3">
		<Button variant="secondary" onclick={cancel} aria-disabled={isSending}>{text.cancel}</Button>
		<Button
			variant="secondary"
			onclick={confirm}
			onkeydown={ignoreHeldKey}
			aria-disabled={isSending}
		>
			{isSending ? words.sending : label}
		</Button>
	</div>
</div>
