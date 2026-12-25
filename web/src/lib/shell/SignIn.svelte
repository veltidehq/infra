<!-- The page that takes the place of each page without a session. -->
<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { getSignInMethods, type SignInMethods } from '#lib/api/client.js';
	import type { Cause } from '#lib/server-status.svelte.js';
	import { causeOf, type Closed, type SignInProblem } from '#lib/session.svelte.js';
	import { text } from '#lib/text.js';
	import { Button } from '#lib/ui/button/index.js';
	import OutsidePage from './OutsidePage.svelte';
	import SignInForm from './SignInForm.svelte';
	import { PAGE_TITLE, focusTitle } from './titles.js';

	interface Props {
		closed: Closed;
		/** When this page takes the place of another one, whose focus is lost. */
		takesFocus: boolean;
		onsignin: (password: string) => Promise<SignInProblem | undefined>;
	}
	let { closed, takesFocus, onsignin }: Props = $props();
	/** The state of sign-in, or why nobody knows it. The page shows nothing before the first answer. */
	let known = $state<SignInMethods['local_account'] | Cause>();
	let isAsking = $state(false);
	let answers = $state(0);
	/** A second answer in a row that no password is set. */
	let isStillWithout = $state(false);
	const words = $derived(known === 'no_password' ? text.noPassword : text.signIn);

	async function ask(): Promise<void> {
		if (isAsking) return;
		isAsking = true;
		const answer = await getSignInMethods();
		known = answer && 'data' in answer ? answer.data.local_account : causeOf(answer?.refusal);
		isAsking = false;
		answers += 1;
	}

	async function askAgain() {
		const before = known;
		await ask();
		isStillWithout = before === 'no_password' && known === 'no_password';
		await tick();
		// The button with the focus went away with the old state.
		if (known !== before) focusTitle(PAGE_TITLE);
	}

	onMount(async () => {
		await ask();
		await tick();
		if (takesFocus) focusTitle(PAGE_TITLE);
	});
</script>

{#snippet command(label: string, line: string)}
	<h2 class="mt-6 text-second-line font-medium">{label}</h2>
	<p
		class="mt-2 rounded-sm border border-rule bg-paper px-4 py-3 font-mono text-mono-small wrap-anywhere text-text-2"
	>
		{line}
	</p>
{/snippet}

{#if known}
	<OutsidePage title={words.title}>
		{#if closed !== 'new'}
			<p class="mt-3">{text.signIn[closed]}</p>
		{/if}
		{#if known === 'on'}
			<p class="mt-3 text-text-2">{text.signIn.detail}</p>
			<SignInForm {onsignin} />
		{:else if known === 'no_password'}
			<p class="mt-3 text-text-2">{text.noPassword.detail}</p>
			{@render command(text.noPassword.withCompose, text.noPassword.composeCommand)}
			{@render command(text.noPassword.withoutContainer, text.noPassword.command)}
			<Button class="mt-8" onclick={askAgain}>
				{isAsking ? text.noPassword.checking : text.noPassword.checkAgain}
			</Button>
			<p role="status" class="mt-3 text-second-line text-text-2">
				{isStillWithout && !isAsking ? text.noPassword.still : ''}
			</p>
		{:else}
			<!-- A new element makes a screen reader say the sentence again after a try that failed. -->
			{#key answers}
				<p role="alert" class="mt-6 rounded-sm bg-clay-wash px-5 py-4">{text.server[known]}</p>
			{/key}
			<Button class="mt-6" onclick={askAgain}>
				{isAsking ? text.server.trying : text.server.tryAgain}
			</Button>
		{/if}
	</OutsidePage>
{/if}
