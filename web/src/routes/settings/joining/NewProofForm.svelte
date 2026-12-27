<!-- The form for a new proof to join: its end date. -->
<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { type CreatedJoinProof, createJoinProof, refusalOf } from '#lib/api/client.js';
	import { getSessionStatus } from '#lib/session.svelte.js';
	import { text } from '#lib/text.js';
	import { Button } from '#lib/ui/button/index.js';
	import { readEnd } from './end-date';
	import { ignoreHeldEnter } from './held-enter';

	interface Props {
		/** What the field has. The panel keeps it during a new sign-in. */
		end: string;
		oncreated: (created: CreatedJoinProof) => void;
		/** The sign-in is too old, so the Server created nothing. */
		ontooold: () => void;
		/** No useful answer came, so the proof is possibly in the list. */
		onlost?: () => void;
		/** What the form says then: where the person finds the proof. */
		lost?: string;
		oncancel: () => void;
	}
	const words = text.joining.form;
	let {
		end = $bindable(),
		oncreated,
		ontooold,
		onlost,
		lost = words.lost,
		oncancel
	}: Props = $props();
	const session = getSessionStatus();
	const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
	const id = $props.id();
	/** The refusals that Infra sends before it creates a proof. Another code can come from a proxy, after the proof. */
	const MADE_NOTHING = ['invalid_request', 'wrong_origin', 'signed_out', 'forbidden'];
	let problem = $state<string>();
	let failure = $state<string>();
	let isSending = $state(false);
	let field: HTMLInputElement | undefined;

	async function refuse(sentence: string) {
		problem = sentence;
		await tick();
		// The person can be on another page when the answer comes.
		field?.focus();
	}

	async function submit(event: SubmitEvent) {
		event.preventDefault();
		if (isSending) return;
		// The message goes away first, so that a screen reader says the same one again.
		problem = failure = undefined;
		const read = readEnd(end);
		if ('problem' in read) {
			await tick();
			return refuse(read.problem);
		}
		isSending = true;
		const answer = await createJoinProof(read.expires_at);
		const refusal = refusalOf(answer);
		// The sign-in page, or the page that does not exist, then takes the place of this one.
		if (refusal === 'signed_out' || refusal === 'forbidden') await session.ask();
		isSending = false;
		if (answer && 'data' in answer) oncreated(answer.data);
		else if (refusal === 'sign_in_too_old') ontooold();
		else if (refusal === 'end_not_permitted') await refuse(words.notPermitted);
		else if (refusal !== undefined && MADE_NOTHING.includes(refusal)) failure = words.refused;
		else {
			failure = lost;
			onlost?.();
		}
	}

	function cancel() {
		// The answer has the only copy of the proof, so the form waits for it.
		if (!isSending) oncancel();
	}

	onMount(() => field?.focus());
</script>

<!-- `novalidate`, because the browser would show a message of its own in place of our sentence. -->
<form novalidate class="mt-6 max-w-sm" onsubmit={submit}>
	<h3 class="text-cell-heading">{words.title}</h3>
	<label for="{id}-end" class="mt-4 block text-label leading-normal">{words.end(zone)}</label>
	<input
		bind:this={field}
		bind:value={end}
		id="{id}-end"
		type="datetime-local"
		onkeydown={ignoreHeldEnter}
		aria-invalid={problem ? 'true' : undefined}
		aria-describedby={problem ? `${id}-problem` : undefined}
		class="mt-2 block min-h-field w-full min-w-0 rounded-sm border border-input bg-canvas px-3 hover:border-text-3 aria-invalid:border-clay"
	/>
	<!-- After Enter in the field the focus does not move, so only a live region makes a screen reader say the sentence. -->
	<div aria-live="polite">
		{#if problem}
			<p id="{id}-problem" class="mt-2 text-second-line text-clay">{problem}</p>
		{/if}
	</div>
	{#if failure}
		<p role="alert" class="mt-5 rounded-sm bg-clay-wash px-5 py-4">{failure}</p>
	{/if}
	<div class="mt-6 flex flex-wrap gap-3">
		<Button type="submit" onkeydown={ignoreHeldEnter} aria-disabled={isSending}>
			{isSending ? words.sending : words.submit}
		</Button>
		<Button variant="secondary" onclick={cancel} aria-disabled={isSending}>{text.cancel}</Button>
	</div>
</form>
