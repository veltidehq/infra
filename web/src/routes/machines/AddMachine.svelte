<!-- The two steps that add a Machine. The second one has the form for a proof, and then the command. -->
<script lang="ts">
	import { onMount, tick } from 'svelte';
	import type { CreatedJoinProof } from '#lib/api/client.js';
	import { getSessionStatus } from '#lib/session.svelte.js';
	import { text } from '#lib/text.js';
	import { Button } from '#lib/ui/button/index.js';
	import { inSevenDays } from '../settings/joining/end-date';
	import { ignoreHeldEnter } from '../settings/joining/held-enter';
	import NewProof from '../settings/joining/NewProof.svelte';
	import NewProofForm from '../settings/joining/NewProofForm.svelte';
	import SignInAgain from '../settings/joining/SignInAgain.svelte';

	interface Props {
		/** Only when the page has something else to show. */
		onclose?: () => void;
		/** The person has the command. */
		ondone: () => void;
	}
	let { onclose, ondone }: Props = $props();

	type Open =
		| { kind: 'form' }
		| { kind: 'signIn'; sentence: string }
		| { kind: 'command'; created: CreatedJoinProof };

	const session = getSessionStatus();
	const words = text.machines;
	const createId = $props.id();
	/** NOTE: the only place with a new proof. It goes away with these steps. */
	let open = $state.raw<Open>();
	let end = $state('');
	let isAskingSession = $state(false);
	let isAlive = true;

	/** Opens the form, or first the password form. */
	async function start() {
		if (isAskingSession) return;
		isAskingSession = true;
		// The page can be open for a long time, so what it knows about the sign-in can be old.
		await session.ask();
		isAskingSession = false;
		if (!isAlive) return;
		end = inSevenDays();
		if (session.current?.is_recent) open = { kind: 'form' };
		else open = { kind: 'signIn', sentence: text.joining.needsSignIn };
	}

	async function cancel() {
		open = undefined;
		await tick();
		document.getElementById(createId)?.focus();
	}

	function finish() {
		open = undefined;
		ondone();
	}

	/** The browser can keep a page that a person leaves, and show it again after Back. */
	function forgetProof() {
		if (open?.kind === 'command') open = undefined;
	}

	onMount(() => () => (isAlive = false));
</script>

<svelte:window onpagehide={forgetProof} />

<h3 class="mt-6 text-cell-heading">{words.install}</h3>
<p class="mt-2 max-w-[58ch] text-text-2">{words.installDetail}</p>

<h3 class="mt-8 text-cell-heading">{words.run}</h3>
{#if !open}
	<p class="mt-2 max-w-[58ch] text-text-2">{words.runDetail}</p>
	<div class="mt-4 flex flex-wrap gap-3">
		<Button
			id={createId}
			onclick={start}
			onkeydown={ignoreHeldEnter}
			aria-disabled={isAskingSession}
		>
			{words.create}
		</Button>
		{#if onclose}
			<Button variant="secondary" onclick={onclose}>{words.close}</Button>
		{/if}
	</div>
{:else if open.kind === 'command'}
	<NewProof
		block={words.command(open.created.token, open.created.agent_address)}
		end={open.created.join_proof.expires_at}
		words={words.created}
		ondone={finish}
	/>
{:else if open.kind === 'form'}
	<NewProofForm
		bind:end
		lost={words.lost}
		oncreated={(created) => (open = { kind: 'command', created })}
		ontooold={() => (open = { kind: 'signIn', sentence: text.joining.signInAgain })}
		oncancel={cancel}
	/>
{:else}
	<SignInAgain
		sentence={open.sentence}
		onsignedin={() => (open = { kind: 'form' })}
		oncancel={cancel}
	/>
{/if}
