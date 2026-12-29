<!-- The frame of every page: sidebar, server band and content. -->
<script lang="ts">
	import '../app.css';
	import { tick, untrack } from 'svelte';
	import { afterNavigate } from '$app/navigation';
	import { page } from '$app/state';
	import { MachineStatus, setMachineStatus } from '#lib/machines.svelte.js';
	import { ServerStatus } from '#lib/server-status.svelte.js';
	import { SessionStatus, setSessionStatus } from '#lib/session.svelte.js';
	import ServerBand from '#lib/shell/ServerBand.svelte';
	import Sidebar from '#lib/shell/Sidebar.svelte';
	import SignIn from '#lib/shell/SignIn.svelte';
	import { DETAIL_TITLE, PAGE_TITLE, focusTitle, isControlFocused } from '#lib/shell/titles.js';
	import { text } from '#lib/text.js';

	const ASK_EVERY_MS = 30_000;

	let { children } = $props();
	const server = new ServerStatus();
	const session = new SessionStatus();
	setSessionStatus(session);
	const machines = new MachineStatus();
	setMachineStatus(machines);
	let hasShownShell = $state(false);
	let signOutFailures = $state(0);
	const skipLinks = [
		{ target: '#list', label: text.skipToList },
		{ target: '#detail', label: text.skipToDetail }
	];

	function askWhenVisible() {
		if (document.visibilityState !== 'visible') return;
		server.ask();
		askForMachines();
	}

	/**
	 * For the badge. The page Machines asks for itself, and more often.
	 * NOTE: a refusal does not ask for the session, because the sign-in page would take the place of a proof that Infra shows only one time.
	 */
	function askForMachines() {
		const asksItself = page.route.id?.startsWith('/machines');
		if (session.current && !asksItself && document.visibilityState === 'visible') machines.ask();
	}

	async function signIn(password: string) {
		const problem = await session.signIn(password);
		if (problem) return problem;
		signOutFailures = 0;
		// The form had the focus, and the page of the same address takes its place.
		await tick();
		focusTitle(PAGE_TITLE, DETAIL_TITLE);
	}

	async function signOut() {
		signOutFailures = (await session.signOut()) ? 0 : signOutFailures + 1;
	}

	afterNavigate(({ type }) => {
		signOutFailures = 0;
		server.ask();
		session.ask();
		askForMachines();
		// A row that opened still has the focus, unless a narrow window hides the list.
		if (type !== 'enter' && !isControlFocused()) focusTitle(PAGE_TITLE, DETAIL_TITLE);
	});
	$effect(() => {
		if (session.isKnown && !session.closed) hasShownShell = true;
	});
	const isOpen = $derived(Boolean(session.current));
	$effect(() => {
		if (isOpen) untrack(askForMachines);
		else machines.forget();
	});
	$effect(() => {
		const timer = setInterval(askWhenVisible, ASK_EVERY_MS);
		return () => clearInterval(timer);
	});
</script>

<svelte:document onvisibilitychange={askWhenVisible} />

{#if session.closed}
	<SignIn closed={session.closed} takesFocus={hasShownShell} onsignin={signIn} />
{:else if session.isKnown}
	{#each skipLinks as { target, label } (target)}
		<a
			href={target}
			class="sr-only z-10 rounded-sm bg-canvas -outline-offset-4 focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:px-5 focus:py-3"
		>
			{label}
		</a>
	{/each}
	<div class="flex min-h-dvh">
		<Sidebar session={session.current} machinesToCheck={machines.toCheck} onsignout={signOut} />
		<div class="flex min-w-0 flex-1 flex-col">
			<p role="status" class="sr-only">
				{server.hasReturned && !session.cause ? text.server.returned : ''}
			</p>
			<ServerBand {server} {session} />
			<!-- A new element makes a screen reader say the sentence again after a try that failed. -->
			{#key signOutFailures}
				{#if signOutFailures}
					<p role="alert" class="bg-clay-wash px-list-gutter py-[18px]">
						{text.userMenu.signOutFailed}
					</p>
				{/if}
			{/key}
			{@render children()}
		</div>
	</div>
{/if}
