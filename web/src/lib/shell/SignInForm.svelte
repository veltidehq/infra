<!-- The fields and the button of the sign-in, with its failure. -->
<script lang="ts">
	import { onDestroy, tick } from 'svelte';
	import type { SignInProblem } from '#lib/session.svelte.js';
	import { text } from '#lib/text.js';
	import { Button } from '#lib/ui/button/index.js';

	interface Props {
		/** Gives nothing when the session started; then this form goes away. */
		onsignin: (password: string) => Promise<SignInProblem | undefined>;
		/** With it, the form is a part of a page, and Cancel closes it. */
		oncancel?: () => void;
	}
	let { onsignin, oncancel }: Props = $props();
	let password = $state('');
	let problem = $state<SignInProblem>();
	let isSending = $state(false);
	let field: HTMLInputElement;
	let isGone = false;
	const id = $props.id();
	const isRefused = $derived(problem?.kind === 'refused');
	const fieldClass =
		'mt-2 block min-h-field w-full rounded-sm border border-input bg-canvas px-3 hover:border-text-3';

	function sentence(problem: SignInProblem): string {
		if (problem.kind === 'tooMany') return text.signIn.tooMany(problem.waitSeconds);
		if (problem.kind === 'refused' || problem.kind === 'wrongOrigin') {
			return text.signIn[problem.kind];
		}
		return text.server[problem.kind];
	}

	async function submit(event: SubmitEvent) {
		event.preventDefault();
		if (isSending) return;
		isSending = true;
		// The message goes away first, so that a screen reader says the same one again.
		problem = undefined;
		const answer = await onsignin(password);
		// Cancel can close the form before the answer comes. A form that is gone must not read its state: Svelte warns then.
		if (isGone) return;
		problem = answer;
		isSending = false;
		if (!isRefused) return;
		await tick();
		field.focus();
	}

	onDestroy(() => (isGone = true));
</script>

<form class="mt-6 max-w-sm" onsubmit={submit}>
	<label for="{id}-name" class="block text-label">{text.signIn.name}</label>
	<!-- A password manager saves the password under this name. -->
	<input
		id="{id}-name"
		name="username"
		autocomplete="username"
		readonly
		value={text.signIn.accountName}
		class={[fieldClass, 'text-text-2']}
	/>
	<label for="{id}-password" class="mt-5 block text-label">{text.signIn.password}</label>
	<input
		bind:this={field}
		bind:value={password}
		id="{id}-password"
		name="password"
		type="password"
		autocomplete="current-password"
		required
		aria-invalid={isRefused ? 'true' : undefined}
		aria-describedby={isRefused ? `${id}-refused` : undefined}
		class={[fieldClass, 'aria-invalid:border-clay']}
	/>
	{#if problem}
		<p
			id={isRefused ? `${id}-refused` : undefined}
			role="alert"
			class={isRefused
				? 'mt-2 text-second-line text-clay'
				: 'mt-5 rounded-sm bg-clay-wash px-5 py-4'}
		>
			{sentence(problem)}
		</p>
	{/if}
	<div class="mt-6 flex flex-wrap gap-3">
		<Button type="submit">
			{isSending ? text.signIn.sending : text.signIn.submit}
		</Button>
		{#if oncancel}
			<Button variant="secondary" onclick={oncancel}>{text.cancel}</Button>
		{/if}
	</div>
</form>
