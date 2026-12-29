<!-- The menu of a Machine with Revoke and Remove, and the confirmation that takes its place. -->
<script lang="ts">
	import { onDestroy, tick, untrack } from 'svelte';
	import { type Machine, removeMachine, revokeAgent } from '#lib/api/client.js';
	import { getMachineStatus } from '#lib/machines.svelte.js';
	import { getSessionStatus } from '#lib/session.svelte.js';
	import Confirmation from '#lib/shell/Confirmation.svelte';
	import { DETAIL_TITLE, focusTitle } from '#lib/shell/titles.js';
	import { text } from '#lib/text.js';
	import { Button } from '#lib/ui/button/index.js';
	import * as DropdownMenu from '#lib/ui/dropdown-menu/index.js';
	import { ignoreHeldEnter } from '../../settings/joining/held-enter';
	import { getOpenMachine } from '../open-machine.svelte.js';

	let { id }: { id: string } = $props();
	const session = getSessionStatus();
	const machines = getMachineStatus();
	const opened = getOpenMachine();
	const words = text.machine.menu;
	/** Only a Machine of the list has a menu. */
	let machine = $state.raw<Machine>();
	let choice = $state<'revoke' | 'remove'>();
	let button = $state<HTMLElement | null>(null);
	let said = $state('');
	let isAlive = true;

	$effect.pre(() => {
		const found = machines.latest?.find((machine) => machine.id === id);
		// The new list can come before the answer to Confirm, which still needs the confirmation.
		if (found || !opened.isEnding) machine = found;
	});

	// Another person was faster.
	$effect(() => {
		if (choice === 'revoke' && machine?.revoked_at && !opened.isEnding) untrack(showRevocation);
	});

	/** False when the list on this page does not have the date yet. */
	async function showRevocation(): Promise<boolean> {
		choice = undefined;
		await tick();
		if (opened.revokedLine) opened.revokedLine.focus();
		else focusTitle(DETAIL_TITLE);
		return Boolean(opened.revokedLine);
	}

	async function finishRevocation() {
		await machines.askAnew();
		// The person can open another page before the new list comes.
		if (!isAlive) return;
		if (!(await showRevocation())) said = words.revocation.done;
	}

	async function finishRemoval() {
		if (machine) await opened.leave(machine);
	}

	async function cancel(hasFailed: boolean) {
		choice = undefined;
		// Infra possibly did it, and only a new list says so.
		if (hasFailed) machines.askAnew();
		await tick();
		button?.focus();
	}

	function takeRefusal(refusal: string): boolean {
		const isGone = refusal === 'not_found';
		if (isGone) opened.lose(id, true);
		return isGone;
	}

	function choose(next: 'revoke' | 'remove') {
		said = '';
		choice = next;
	}

	onDestroy(() => (isAlive = false));
</script>

<!-- Visible while the list on this page does not have the date yet, because nothing else then says that it worked. -->
<p role="status" class={said && machine?.revoked_at === null ? 'mt-4' : 'sr-only'}>{said}</p>
{#if machine && session.canManageMachines}
	{const { name } = $derived(machine)}
	{#if choice === 'revoke'}
		<Confirmation
			words={words.revocation}
			send={() => revokeAgent(id)}
			ondone={finishRevocation}
			onrefused={takeRefusal}
			oncancel={cancel}
			bind:isSending={opened.isEnding}
		/>
	{:else if choice === 'remove'}
		<Confirmation
			words={{ ...words.removal, sentence: words.removal.sentence(name) }}
			send={() => removeMachine(id)}
			ondone={finishRemoval}
			onrefused={takeRefusal}
			oncancel={cancel}
			bind:isSending={opened.isEnding}
		/>
	{:else}
		<DropdownMenu.Root>
			<!-- Cancel gives the focus back to this button, also while the person still holds the key. -->
			<DropdownMenu.Trigger onkeydown={ignoreHeldEnter}>
				{#snippet child({ props })}
					<Button
						{...props}
						bind:ref={button}
						variant="secondary"
						size="sm"
						class="mt-4"
						aria-label={words.openFor(name)}
					>
						{words.open}
					</Button>
				{/snippet}
			</DropdownMenu.Trigger>
			<!-- The menu gives the focus back to its button, but a confirmation takes it. -->
			<DropdownMenu.Content onCloseAutoFocus={(event) => choice && event.preventDefault()}>
				{#if machine.revoked_at === null}
					<DropdownMenu.Item onSelect={() => choose('revoke')}>{words.revoke}</DropdownMenu.Item>
				{/if}
				<DropdownMenu.Item onSelect={() => choose('remove')}>{words.remove}</DropdownMenu.Item>
			</DropdownMenu.Content>
		</DropdownMenu.Root>
	{/if}
{/if}
