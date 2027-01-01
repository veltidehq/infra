<!-- The form for an accepted risk: on which Machines, until when and why. It chooses nothing for the person. -->
<script lang="ts">
	import { type Snippet, tick, untrack } from 'svelte';
	import type { AffectedMachine } from '#lib/api/client.js';
	import { systemInWords } from '#lib/finding-words.js';
	import { riskWords } from '#lib/risk-words.js';
	import TroubleText from '#lib/shell/TroubleText.svelte';
	import { text } from '#lib/text.js';
	import { Button } from '#lib/ui/button/index.js';
	import { ignoreHeldEnter } from '../../../settings/joining/held-enter';
	import { type Answers, type Field, type Problem, firstDay, firstProblem } from './answers';

	interface Props {
		/** Each one has a Finding without an accepted risk. One that has it no more leaves this list. */
		machines: AffectedMachine[];
		/** The last end date that Infra permits, by its own clock. */
		last: string;
		isExploited: boolean;
		/** After "wrong day", `last` is the newest one. */
		send: (machines: string[], until: string, reason: string) => Promise<'wrong day' | undefined>;
		oncancel: () => void;
	}
	let { machines, last, isExploited, send, oncancel }: Props = $props();
	const words = riskWords.form;
	const id = $props.id();
	let where = $state<Answers['where']>();
	let ticks = $state<string[]>([]);
	let until = $state('');
	let reason = $state('');
	let isSending = $state(false);
	/** The clock of the last press, because a form can be open at midnight. */
	let now = $state(Date.now());
	/** The field whose problem a press showed. */
	let pressed = $state<Field>();
	/** The Server has another clock than this browser. */
	let refusedDay = $state<string>();
	let form = $state<HTMLFormElement>();

	/** NOTE: only from the start. When one is left later, the person possibly chose another one. */
	const isOnlyOne = untrack(() => machines.length === 1);
	const only = $derived(isOnlyOne ? machines[0] : undefined);
	/** Without a Machine that left the list. */
	const chosen = $derived.by(() => {
		const all = machines.map(({ id }) => id);
		return only || where === 'all' ? all : all.filter((id) => ticks.includes(id));
	});
	const problem = $derived.by<Problem | undefined>(() => {
		const answers = { where: only ? 'all' : where, chosen, until, reason } as const;
		const found = firstProblem(answers, now, last);
		const isDayNext = !found || found.field === 'reason';
		if (isDayNext && refusedDay && refusedDay === until)
			return { field: 'until', words: words.problems.wrongDay(last) };
		return found;
	});
	const shown = $derived(problem?.field === pressed ? problem : undefined);
	/** About the chosen Machines, and about all of them before a choice. */
	const updates = $derived.by(() => {
		const some = machines.filter(({ id }) => !chosen.length || chosen.includes(id));
		return some.filter(({ fix }) => fix === 'available').length;
	});
	const fieldClass =
		'mt-2 block w-full min-w-0 rounded-sm border border-input bg-canvas px-3 hover:border-text-3 aria-invalid:border-clay';
	/** The calendar button in the field has the focus too, and then the field itself has no ring in Chromium. */
	const ringClass =
		'focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-focus';
	const optionClass = 'flex min-h-8 items-center gap-2.5 wrap-anywhere';
	const boxClass = 'size-6 shrink-0 accent-forest-ink';

	async function showProblem() {
		// The message goes away first, so that a screen reader says the same one again.
		pressed = undefined;
		await tick();
		pressed = problem?.field;
		await tick();
		form?.querySelector<HTMLElement>(`[data-field="${pressed}"]`)?.focus();
	}

	async function submit(event: SubmitEvent) {
		event.preventDefault();
		if (isSending) return;
		now = Date.now();
		if (problem) return showProblem();
		isSending = true;
		const answer = await send(chosen, until, reason.trim());
		isSending = false;
		if (answer !== 'wrong day') return;
		refusedDay = until;
		await showProblem();
	}
</script>

{#snippet message(field: Field)}
	<div aria-live="polite">
		{#if shown?.field === field}
			<p id="{id}-{field}-problem" class="mt-2 text-second-line text-clay">{shown.words}</p>
		{/if}
	</div>
{/snippet}

{#snippet choice(value: NonNullable<Answers['where']>, label: string)}
	<label class={optionClass}>
		<input
			type="radio"
			name="{id}-where"
			{value}
			bind:group={where}
			data-field={value === 'all' ? 'where' : undefined}
			aria-describedby={shown?.field === 'where' ? `${id}-where-problem` : undefined}
			class={boxClass}
		/>
		{label}
	</label>
{/snippet}

{#snippet part(title: string, field: Field, content: Snippet)}
	<fieldset class="mt-6 min-w-0">
		<legend class="text-label">{title}</legend>
		<div class="mt-2">{@render content()}</div>
		{@render message(field)}
	</fieldset>
{/snippet}

<!-- `novalidate`, because the browser would show a message of its own in place of our sentence. -->
<form bind:this={form} novalidate onsubmit={submit}>
	<p class="mt-3 text-text-2">{words.effect}</p>
	{#if updates}
		<p class="mt-3">
			<TroubleText words={only ? words.updateOfOne : words.update(updates)} />
		</p>
	{/if}

	{#if only}
		<p class="mt-6 text-label">{words.where}</p>
		<p class="mt-2 wrap-anywhere">{only.name}</p>
	{:else}
		{#snippet places()}
			{@render choice('all', words.onAll(machines.length))}
			{@render choice('some', words.onSome)}
		{/snippet}
		{@render part(words.where, 'where', places)}
		{#if where === 'some'}
			{#snippet boxes()}
				<div class="max-h-80 overflow-y-auto rounded-sm border border-rule px-3 py-2">
					{#each machines as { id: machine, name, system, release }, place (machine)}
						<label class={optionClass}>
							<input
								type="checkbox"
								value={machine}
								bind:group={ticks}
								data-field={place ? undefined : 'machines'}
								aria-describedby={shown?.field === 'machines'
									? `${id}-machines-problem`
									: undefined}
								class={boxClass}
							/>
							<span class="min-w-0">
								{name}
								{#if system !== null && release !== null}
									<span class="text-text-2">{systemInWords(system, release)}</span>
								{/if}
							</span>
						</label>
					{/each}
				</div>
			{/snippet}
			{@render part(words.machines, 'machines', boxes)}
		{/if}
	{/if}

	<label for="{id}-until" class="mt-6 block text-label leading-normal">
		{words.until(last)}
	</label>
	<input
		id="{id}-until"
		type="date"
		min={firstDay(now)}
		max={last}
		bind:value={until}
		onkeydown={ignoreHeldEnter}
		data-field="until"
		aria-invalid={shown?.field === 'until' ? 'true' : undefined}
		aria-describedby={shown?.field === 'until' ? `${id}-until-problem` : undefined}
		class={['min-h-field sm:w-60', ringClass, fieldClass]}
	/>
	{@render message('until')}

	<label for="{id}-reason" class="mt-6 block text-label leading-normal">{words.why}</label>
	<textarea
		id="{id}-reason"
		rows="3"
		bind:value={reason}
		data-field="reason"
		aria-invalid={shown?.field === 'reason' ? 'true' : undefined}
		aria-describedby={shown?.field === 'reason' ? `${id}-reason-problem` : undefined}
		class={['py-2', fieldClass]}></textarea>
	{@render message('reason')}

	<p class="mt-6 text-text-2">{words.earlier(isExploited)}</p>
	<!-- What the button still needs, before anybody presses it. -->
	{#if problem}<p id="{id}-needs" class="mt-6 text-second-line text-text-2">{problem.words}</p>{/if}
	<div class={['flex flex-wrap gap-3', problem ? 'mt-3' : 'mt-6']}>
		<Button
			type="submit"
			onkeydown={ignoreHeldEnter}
			aria-disabled={isSending || Boolean(problem)}
			aria-describedby={problem ? `${id}-needs` : undefined}
		>
			{isSending ? words.sending : words.submit(chosen.length)}
		</Button>
		<Button
			variant="secondary"
			onclick={() => {
				if (!isSending) oncancel();
			}}
			aria-disabled={isSending}
		>
			{text.cancel}
		</Button>
		<p class="self-center text-second-line text-text-2">{words.saved}</p>
	</div>
</form>
