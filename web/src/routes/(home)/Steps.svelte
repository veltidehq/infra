<!-- The two steps of a new install with their state. The first open one has the lime action. -->
<script lang="ts">
	import type { Path } from '$app/types';
	import { homeWords } from '#lib/home-words.js';
	import { getSessionStatus } from '#lib/session.svelte.js';
	import StatusChip from '#lib/shell/StatusChip.svelte';
	import { ButtonLink } from '#lib/ui/button/index.js';

	interface Props {
		/** `undefined` until Infra answers. */
		hasData: boolean | undefined;
		hasMachine: boolean | undefined;
	}
	let { hasData, hasMachine }: Props = $props();
	const words = homeWords.steps;
	const session = getSessionStatus();
	const steps = $derived([
		{
			...words.data,
			isDone: hasData,
			canDo: session.canManageSettings,
			path: 'settings/vulnerability-data' as Path
		},
		{
			...words.machine,
			isDone: hasMachine,
			canDo: session.canManageMachines,
			path: 'machines' as Path
		}
	]);
	/** No later step is the first open one while nobody knows the state of an earlier one. */
	const first = $derived(steps.find(({ isDone }) => !isDone));
</script>

<ol role="list" class="mt-5 max-w-[58ch]">
	{#each steps as step (step.path)}
		<li class="border-t border-rule py-5 first:border-t-0">
			<h3 class="flex flex-wrap items-center gap-x-3 gap-y-2 text-cell-heading">
				{step.title}
				{#if step.isDone !== undefined}
					<StatusChip
						icon={step.isDone ? 'tick' : 'open'}
						words={step.isDone ? words.done : words.open}
					/>
				{/if}
			</h3>
			<p class="mt-2 text-text-2">{step.detail}</p>
			{#if step.isDone === false}
				{#if step.canDo}
					<ButtonLink
						path={step.path}
						variant={step === first ? 'default' : 'secondary'}
						class="mt-4"
					>
						{step.action}
					</ButtonLink>
				{:else}
					<p class="mt-2">{words.ask}</p>
				{/if}
			{/if}
		</li>
	{/each}
</ol>
