<!-- Machines: each one that joined, the first that joined first, and the steps to add one. -->
<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { type Machine, getMachines, refusalOf } from '#lib/api/client.js';
	import { getSessionStatus } from '#lib/session.svelte.js';
	import Columns from '#lib/shell/Columns.svelte';
	import { DETAIL_TITLE, PAGE_TITLE, focusTitle } from '#lib/shell/titles.js';
	import { momentInWords, text } from '#lib/text.js';
	import { Button } from '#lib/ui/button/index.js';
	import { ignoreHeldEnter } from '../settings/joining/held-enter';
	import AddMachine from './AddMachine.svelte';

	/** A Machine must appear 6 s after its join, and the answer needs time too. */
	const ASK_EVERY_MS = 4000;
	const ADD_BUTTON = 'add-machine';

	const session = getSessionStatus();
	const words = text.machines;
	/** The rows of the page. Only an empty list changes by itself. */
	let shown = $state.raw<Machine[]>();
	/** The last useful answer. */
	let latest = $state.raw<Machine[]>([]);
	let isAsking = $state(false);
	let failures = $state(0);
	let isAdding = $state(false);
	let said = $state('');
	let failure = $state<HTMLElement>();
	let isAlive = true;

	const newCount = $derived.by(() => {
		const known = new Set(shown?.map((machine) => machine.id));
		return shown ? latest.filter((machine) => !known.has(machine.id)).length : 0;
	});
	const hasSteps = $derived(session.canManageMachines && shown && (isAdding || !shown.length));

	async function ask() {
		if (isAsking) return;
		isAsking = true;
		const answer = await getMachines();
		const refusal = refusalOf(answer);
		// The sign-in page then takes the place of this one, or the steps go away.
		if (refusal === 'signed_out' || refusal === 'forbidden') await session.ask();
		if (!isAlive) return;
		isAsking = false;
		if (answer && 'data' in answer) await take(answer.data.machines);
		// With rows, the page keeps what it shows, and the band of the layout says that Infra is away.
		else if (!shown) failures += 1;
	}

	async function take(machines: Machine[]) {
		latest = machines;
		if (shown?.length) return;
		const hadFocus = failure?.contains(document.activeElement);
		if (shown && machines.length) said = words.joined(machines.map((machine) => machine.name));
		// The steps that are open in an empty list stay when the first Machine comes.
		if (!machines.length) isAdding = true;
		shown = machines;
		await tick();
		if (hadFocus) focusTitle(PAGE_TITLE);
	}

	function askAgain() {
		if (shown && document.visibilityState === 'visible') ask();
	}

	async function update() {
		shown = latest;
		await tick();
		focusTitle(PAGE_TITLE);
	}

	async function add() {
		isAdding = true;
		await tick();
		focusTitle(DETAIL_TITLE);
	}

	/** Goes back to the list. Without a Machine, there is nothing to go back to. */
	async function close() {
		if (shown?.length) isAdding = false;
		await tick();
		const button = document.getElementById(ADD_BUTTON);
		if (button) button.focus();
		else focusTitle(DETAIL_TITLE);
	}

	onMount(() => {
		ask();
		const timer = setInterval(askAgain, ASK_EVERY_MS);
		return () => {
			clearInterval(timer);
			isAlive = false;
		};
	});
</script>

<svelte:document onvisibilitychange={askAgain} />

<Columns
	title={words.title}
	summary={words.summary}
	detailTitle={hasSteps ? words.add : words.detailTitle}
	hasClosedRows
>
	{#snippet list()}
		<!-- Both are always there, because a screen reader follows only a region that was there before its text. -->
		<p role="status" class="sr-only">{said}</p>
		<div
			class={[
				'flex flex-wrap items-center gap-x-6 gap-y-3 px-list-gutter',
				newCount && 'bg-chip py-row-y-wide'
			]}
		>
			<p role="status" class="font-medium">{newCount ? words.newOnes(newCount) : ''}</p>
			{#if newCount}
				<Button variant="secondary" size="sm" class="bg-canvas" onclick={update}>
					{words.update}
				</Button>
			{/if}
		</div>
		<div aria-busy={isAsking && !shown} class="pb-9">
			{#if shown?.length}
				<!-- Safari takes the list role from a list without markers, and a screen reader then names no list. -->
				<ul role="list" class="px-list-gutter">
					{#each shown as machine (machine.id)}
						<li
							class="border-t border-rule py-row-y-wide text-second-line text-text-2 first:border-t-0"
						>
							<p class="text-row-title wrap-anywhere text-text">{machine.name}</p>
							<p class="mt-1">
								{words.joinedOn}
								<!-- HTML permits three digits after the second, and the API gives six. -->
								<time datetime={new Date(machine.joined_at).toISOString()}>
									{momentInWords(machine.joined_at)}
								</time>
							</p>
						</li>
					{/each}
				</ul>
				{#if session.canManageMachines}
					<div class="mt-6 px-list-gutter">
						<Button id={ADD_BUTTON} variant="secondary" onclick={add} onkeydown={ignoreHeldEnter}>
							{words.add}
						</Button>
					</div>
				{/if}
			{:else if shown}
				<p class="px-list-gutter">{words.none}</p>
				{#if !session.canManageMachines}
					<p class="mt-2 px-list-gutter text-text-2">{words.ask}</p>
				{/if}
			{:else if failures}
				<div
					bind:this={failure}
					class="flex flex-wrap items-center gap-x-6 gap-y-3 bg-clay-wash px-list-gutter py-[18px]"
				>
					<!-- A new element makes a screen reader say the sentence again after a try that failed. -->
					{#key failures}
						<p role="alert" class="min-w-0 flex-1 basis-40">{words.failed}</p>
					{/key}
					<Button variant="secondary" onclick={ask} aria-disabled={isAsking}>
						{isAsking ? words.trying : words.tryAgain}
					</Button>
				</div>
			{:else}
				<div aria-hidden="true" class="px-list-gutter">
					{#each { length: 4 }, row (row)}
						<div class="border-t border-rule py-row-y-wide first:border-t-0">
							<div class="h-5 w-32 rounded-sm bg-chip"></div>
							<div class="mt-1.5 h-4 w-48 max-w-full rounded-sm bg-chip"></div>
						</div>
					{/each}
				</div>
			{/if}
		</div>
	{/snippet}
	{#if hasSteps}
		<AddMachine onclose={shown?.length ? close : undefined} ondone={close} />
	{:else}
		<p class="mt-2.5 max-w-[58ch] text-text-2">{words.detail}</p>
	{/if}
</Columns>
