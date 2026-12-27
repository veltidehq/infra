<!-- The Joining panel: the proofs to join, and the one thing that is open in it. -->
<script lang="ts">
	import { onMount, tick } from 'svelte';
	import {
		type CreatedJoinProof,
		type JoinProof,
		getJoinProofs,
		refusalOf
	} from '#lib/api/client.js';
	import { getSessionStatus } from '#lib/session.svelte.js';
	import { DETAIL_TITLE, focusTitle } from '#lib/shell/titles.js';
	import { momentInWords, text } from '#lib/text.js';
	import { Button } from '#lib/ui/button/index.js';
	import { inSevenDays } from './end-date';
	import { ignoreHeldEnter } from './held-enter';
	import NewProof from './NewProof.svelte';
	import NewProofForm from './NewProofForm.svelte';
	import ProofRow from './ProofRow.svelte';
	import SignInAgain from './SignInAgain.svelte';
	import Withdrawal from './Withdrawal.svelte';

	/** What needs a sign-in from the last 15 minutes. `id` is the proof to withdraw. */
	type Change = { kind: 'form' } | { kind: 'withdrawal'; id: string };
	type Open =
		| Change
		| { kind: 'signIn'; before: Change; sentence: string }
		| { kind: 'proof'; created: CreatedJoinProof };

	const session = getSessionStatus();
	const words = text.joining;
	/** NOTE: the only place with a new proof. It goes away with this page. */
	let open = $state.raw<Open>();
	let end = $state('');
	let proofs = $state.raw<JoinProof[]>();
	let failures = $state(0);
	let isLoading = $state(true);
	let isAskingSession = $state(false);
	let said = $state('');
	let failure = $state<HTMLElement>();
	let isAlive = true;
	/** Only the answer to the last question counts, because an earlier one can miss a change. */
	let questions = 0;

	const valid = $derived(proofs?.filter((proof) => proof.is_valid) ?? []);
	const ended = $derived(proofs?.filter((proof) => !proof.is_valid) ?? []);
	/** The proof whose row has the open thing: the confirmation, or the password form before it. */
	const openRow = $derived.by(() => {
		const change = open?.kind === 'signIn' ? open.before : open;
		return change?.kind === 'withdrawal' ? change.id : undefined;
	});
	const buttonOf = (one: Change) => (one.kind === 'form' ? 'create-proof' : `withdraw-${one.id}`);

	async function load() {
		questions += 1;
		const question = questions;
		isLoading = true;
		const answer = await getJoinProofs();
		const refusal = refusalOf(answer);
		// The sign-in page, or the page that does not exist, then takes the place of this one.
		if (refusal === 'signed_out' || refusal === 'forbidden') await session.ask();
		if (!isAlive || question !== questions) return;
		isLoading = false;
		const hadFocus = failure?.contains(document.activeElement);
		// Without an answer, the old list could show a proof as valid that is withdrawn.
		proofs = answer && 'data' in answer ? answer.data.join_proofs : undefined;
		if (!proofs) failures += 1;
		await closeWithoutRow();
		await tick();
		if (hadFocus && proofs) focusTitle(DETAIL_TITLE);
	}

	/** Opens a change, or first the password form. */
	async function start(next: Change) {
		if (isAskingSession) return;
		isAskingSession = true;
		// The page can be open for a long time, so what it knows about the sign-in can be old.
		await session.ask();
		isAskingSession = false;
		if (!isAlive) return;
		said = '';
		if (next.kind === 'form') end = inSevenDays();
		if (session.current?.is_recent) open = next;
		else askForPassword(next, words.needsSignIn);
		// A new list can arrive during the question about the session.
		await closeWithoutRow();
	}

	function askForPassword(before: Change, sentence: string) {
		open = { kind: 'signIn', before, sentence };
	}

	/** Closes a change and puts the focus back on the button that opened it. */
	async function cancel(closed: Change) {
		open = undefined;
		await tick();
		document.getElementById(buttonOf(closed))?.focus();
	}

	async function closeWithTitle() {
		open = undefined;
		await tick();
		focusTitle(DETAIL_TITLE);
	}

	/** The row of the open change can go away with a new list, and then nothing on the page could close it. */
	async function closeWithoutRow() {
		if (openRow && !valid.some((proof) => proof.id === openRow)) await closeWithTitle();
	}

	async function cancelWithdrawal(closed: Change, hasFailed: boolean) {
		await cancel(closed);
		if (!hasFailed) return;
		await load();
		// The proof can be withdrawn after all, and then the button with the focus went away.
		if (isAlive && document.activeElement === document.body) focusTitle(DETAIL_TITLE);
	}

	async function finishWithdrawal() {
		await load();
		if (!isAlive) return;
		said = words.withdrawal.done;
		await closeWithTitle();
	}

	function show(created: CreatedJoinProof) {
		open = { kind: 'proof', created };
		load();
	}

	/** The browser can keep a page that a person leaves, and show it again after Back. */
	function forgetProof() {
		if (open?.kind === 'proof') open = undefined;
	}

	onMount(() => {
		load();
		return () => (isAlive = false);
	});
</script>

<svelte:window onpagehide={forgetProof} />

{#snippet signInAgain(before: Change, sentence: string)}
	<SignInAgain {sentence} onsignedin={() => (open = before)} oncancel={() => cancel(before)} />
{/snippet}

{#snippet withdrawal(proof: JoinProof, own: Change)}
	{#if !open}
		<Button
			id={buttonOf(own)}
			variant="secondary"
			size="sm"
			class="mt-3"
			aria-label={words.withdrawal.openFor(momentInWords(proof.expires_at))}
			onclick={() => start(own)}
			onkeydown={ignoreHeldEnter}
			aria-disabled={isAskingSession}
		>
			{words.withdrawal.open}
		</Button>
	{:else if openRow === proof.id}
		{#if open.kind === 'signIn'}
			{@render signInAgain(open.before, open.sentence)}
		{:else}
			<Withdrawal
				id={proof.id}
				onwithdrawn={finishWithdrawal}
				ontooold={() => askForPassword(own, words.needsSignIn)}
				oncancel={(hasFailed) => cancelWithdrawal(own, hasFailed)}
			/>
		{/if}
	{/if}
{/snippet}

<p class="mt-2.5 max-w-[58ch] text-text-2">{words.detail}</p>
<p role="status" class="sr-only">{said}</p>

{#if !open}
	<Button
		id={buttonOf({ kind: 'form' })}
		class="mt-6"
		onclick={() => start({ kind: 'form' })}
		onkeydown={ignoreHeldEnter}
		aria-disabled={isAskingSession}
	>
		{words.create}
	</Button>
{:else if open.kind === 'proof'}
	<NewProof
		block={open.created.token}
		end={open.created.join_proof.expires_at}
		words={words.created}
		ondone={closeWithTitle}
	/>
{:else if open.kind === 'form'}
	<NewProofForm
		bind:end
		oncreated={show}
		ontooold={() => askForPassword({ kind: 'form' }, words.signInAgain)}
		onlost={load}
		oncancel={() => cancel({ kind: 'form' })}
	/>
{:else if open.kind === 'signIn' && open.before.kind === 'form'}
	{@render signInAgain(open.before, open.sentence)}
{/if}

<div aria-busy={isLoading} class="mt-9 max-w-[66ch]">
	{#if proofs}
		<!-- Safari takes the list role from a list without markers, and a screen reader then names no list. -->
		{#if valid.length}
			<ul role="list">
				{#each valid as proof (proof.id)}
					<ProofRow {proof}>
						{@render withdrawal(proof, { kind: 'withdrawal', id: proof.id })}
					</ProofRow>
				{/each}
			</ul>
		{/if}
		{#if ended.length}
			<h3 class="pb-3 text-cell-heading not-first:pt-7">{words.endedTitle}</h3>
			<ul role="list">
				{#each ended as proof (proof.id)}
					<ProofRow {proof} />
				{/each}
			</ul>
		{/if}
		{#if !proofs.length}
			<p>{words.none}</p>
		{/if}
	{:else if failures}
		<div
			bind:this={failure}
			class="flex flex-wrap items-center gap-x-6 gap-y-3 rounded-sm bg-clay-wash px-5 py-4"
		>
			<!-- A new element makes a screen reader say the sentence again after a try that failed. -->
			{#key failures}
				<p role="alert" class="min-w-0 flex-1 basis-40">{words.failed}</p>
			{/key}
			<Button variant="secondary" onclick={() => isLoading || load()} aria-disabled={isLoading}>
				{isLoading ? words.trying : words.tryAgain}
			</Button>
		</div>
	{:else}
		<div aria-hidden="true">
			{#each { length: 3 }, row (row)}
				<div class="border-t border-rule py-row-y-wide">
					<div class="h-5 w-24 rounded-sm bg-chip"></div>
					<div class="mt-1.5 h-4 w-56 max-w-full rounded-sm bg-chip"></div>
				</div>
			{/each}
		</div>
	{/if}
</div>
