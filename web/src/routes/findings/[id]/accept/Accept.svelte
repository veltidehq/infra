<!-- The tab "Accept the risk": the Machines that a person can choose, and what the form does with the answer of Infra. -->
<script lang="ts">
	import { tick, untrack } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import {
		type AffectedMachine,
		type Answer,
		getVulnerabilityMachines,
		refusalOf
	} from '#lib/api/client.js';
	import { acceptRisk, getRiskSettings } from '#lib/api/risks.js';
	import { riskWords } from '#lib/risk-words.js';
	import { getSessionStatus } from '#lib/session.svelte.js';
	import { DETAIL_TITLE, focusTitle } from '#lib/shell/titles.js';
	import { hasEnded } from '#lib/state-words.js';
	import { Button } from '#lib/ui/button/index.js';
	import { vulnerabilityWords } from '#lib/vulnerability-words.js';
	import { queryOf, readFilter } from '../../filter';
	import { getOpenVulnerability } from '../../open-vulnerability.svelte.js';
	import Failure from '../Failure.svelte';
	import Skeleton from '../Skeleton.svelte';
	import { VulnerabilityAnswer, getDetail } from '../vulnerability-answer.svelte.js';
	import AcceptForm from './AcceptForm.svelte';

	let { id }: { id: string } = $props();
	const words = riskWords.form;
	const session = getSessionStatus();
	const opened = getOpenVulnerability();
	const detail = getDetail();
	const affected = untrack(() => new VulnerabilityAnswer(id, askForBoth));
	/** The refusals that Infra sends before it saves something. Another code can come from a proxy, after that. */
	const SAVED_NOTHING = ['invalid_request', 'wrong_origin', 'signed_out', 'forbidden'];
	const canAccept = ({ state, accepted_risk }: AffectedMachine) =>
		!hasEnded(state) && !accepted_risk;
	const now = $derived(affected.latest?.machines.filter(canAccept));
	/** The IDs of the first answer. NOTE: a Machine that comes later is no part of what the person chose. */
	let first = $state.raw<Set<string>>();
	$effect.pre(() => {
		if (now && !first) first = new Set(now.map(({ id }) => id));
	});
	const machines = $derived(now?.filter(({ id }) => first?.has(id)));
	let failure = $state({ words: '', count: 0 });

	/** The Machines and the last day together, because the form needs both. */
	async function askForBoth(
		id: string
	): Promise<Answer<{ machines: AffectedMachine[]; last_day: string }>> {
		const [known, settings] = await Promise.all([getVulnerabilityMachines(id), getRiskSettings()]);
		if (!known || !('data' in known)) return known;
		if (!settings || !('data' in settings)) return settings;
		return { data: { machines: known.data.machines, last_day: settings.data.last_day } };
	}

	function fail(sentence: string) {
		failure = { words: sentence, count: failure.count + 1 };
	}

	async function openOverview() {
		const query = queryOf(readFilter(page.url.searchParams));
		const path = `findings/${id}` as const;
		await goto(resolve(query ? (`${path}?${query}` as const) : path), { reset: false });
		await tick();
		focusTitle(DETAIL_TITLE);
	}

	/** Gives "wrong day" when the Server refuses the end date, which the form then asks for again. */
	async function send(machine_ids: string[], until: string, reason: string) {
		failure = { ...failure, words: '' };
		const answer = await acceptRisk(id, { machine_ids, until, reason });
		const refusal = refusalOf(answer);
		// The sign-in page, or the page that does not exist, then takes the place of this one.
		if (refusal === 'signed_out' || refusal === 'forbidden') await session.ask();
		if (refusal === 'end_not_permitted') {
			// Possibly somebody changed the longest time while the form was open.
			await affected.renew();
			return 'wrong day';
		}
		if (answer && 'data' in answer && answer.data.machine_count) {
			const { machine_count } = answer.data;
			detail.renew();
			opened.onchanged(words.done(machine_count, until));
			// The person can be on another page when the answer comes.
			if (page.params.id === id && page.route.id?.endsWith('/accept')) await openOverview();
			return undefined;
		}
		if (refusal && SAVED_NOTHING.includes(refusal)) fail(words.refused);
		else {
			fail(refusal === 'not_found' || (answer && 'data' in answer) ? words.nothing : words.lost);
			await affected.renew();
		}
		return undefined;
	}
</script>

<div bind:this={affected.box} aria-busy={affected.isAsking && !machines} class="max-w-xl">
	<h3 class="mt-6 text-cell-heading">{words.title}</h3>
	<!-- A new element makes a screen reader say the sentence again after a try that failed. -->
	{#key failure.count}
		{#if failure.words}
			<p role="alert" class="mt-5 rounded-sm bg-clay-wash px-5 py-4">{failure.words}</p>
		{/if}
	{/key}
	{#if !session.canAcceptRisk}
		<p class="mt-5">{words.noRight}</p>
	{:else if machines?.length && affected.latest}
		<AcceptForm
			{machines}
			last={affected.latest.last_day}
			isExploited={detail.latest?.is_exploited ?? false}
			{send}
			oncancel={openOverview}
		/>
	{:else if machines}
		<p class="mt-5">{words.nothingLeft}</p>
		<Button variant="secondary" class="mt-5" onclick={openOverview}>{words.back}</Button>
	{:else if affected.failures}
		<Failure
			words={vulnerabilityWords.machines.failed}
			failures={affected.failures}
			isAsking={affected.isAsking}
			ask={affected.ask}
		/>
	{:else}
		<Skeleton rows={4} />
	{/if}
</div>
