<!-- All Machines of a CVE: the answer about them, its skeleton and its failure. -->
<script lang="ts">
	import { untrack } from 'svelte';
	import { getVulnerabilityMachines } from '#lib/api/client.js';
	import { vulnerabilityWords } from '#lib/vulnerability-words.js';
	import Failure from '../Failure.svelte';
	import Skeleton from '../Skeleton.svelte';
	import { VulnerabilityAnswer } from '../vulnerability-answer.svelte.js';
	import MachineTable from './MachineTable.svelte';

	let { id }: { id: string } = $props();
	const words = vulnerabilityWords.machines;
	const answer = untrack(() => new VulnerabilityAnswer(id, getVulnerabilityMachines));
</script>

<div bind:this={answer.box} aria-busy={answer.isAsking && !answer.latest}>
	{#if answer.latest}
		<MachineTable {id} latest={answer.latest.machines} />
	{:else if answer.failures}
		<Failure
			words={words.failed}
			failures={answer.failures}
			isAsking={answer.isAsking}
			ask={answer.ask}
		/>
	{:else}
		<Skeleton rows={6} />
	{/if}
</div>
