<!-- The password form in the place of the thing that needs a new sign-in. The page around it stays. -->
<script lang="ts">
	import { onMount } from 'svelte';
	import { getSessionStatus } from '#lib/session.svelte.js';
	import SignInForm from '#lib/shell/SignInForm.svelte';

	interface Props {
		/** Why the sign-in is necessary. */
		sentence: string;
		onsignedin: () => void;
		oncancel: () => void;
	}
	let { sentence, onsignedin, oncancel }: Props = $props();
	const session = getSessionStatus();
	let reason: HTMLElement;
	let isOpen = true;

	async function signIn(password: string) {
		const problem = await session.signIn(password);
		// After Cancel, an answer that comes late must not open the change.
		if (!problem && isOpen) onsignedin();
		return problem;
	}

	onMount(() => {
		reason.focus();
		return () => (isOpen = false);
	});
</script>

<div class="mt-6">
	<p bind:this={reason} tabindex="-1" class="font-medium">{sentence}</p>
	<SignInForm onsignin={signIn} {oncancel} />
</div>
