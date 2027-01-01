<!-- What a CVE is and where its fix is, with its first Machines beside it. -->
<script lang="ts">
	import { untrack } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import { getVulnerabilityMachines } from '#lib/api/client.js';
	import { browseWords, findingWords, stepsInWords } from '#lib/finding-words.js';
	import { riskWords } from '#lib/risk-words.js';
	import { getSessionStatus } from '#lib/session.svelte.js';
	import ExploitedPill from '#lib/shell/ExploitedPill.svelte';
	import Severity from '#lib/shell/Severity.svelte';
	import { hasEnded, statesInWords } from '#lib/state-words.js';
	import { Button } from '#lib/ui/button/index.js';
	import { vulnerabilityWords as words } from '#lib/vulnerability-words.js';
	import { queryOf, readFilter } from '../filter';
	import Acceptances from './Acceptances.svelte';
	import Description from './Description.svelte';
	import Failure from './Failure.svelte';
	import FirstMachines from './FirstMachines.svelte';
	import Skeleton from './Skeleton.svelte';
	import { VulnerabilityAnswer, getDetail } from './vulnerability-answer.svelte.js';

	let { id }: { id: string } = $props();
	const detail = getDetail();
	const session = getSessionStatus();
	const affected = untrack(() => new VulnerabilityAnswer(id, getVulnerabilityMachines));
	const one = $derived(detail.latest);
	const machines = $derived(affected.latest?.machines);
	/** The times have one form, so the order of the texts is the one of the times. */
	const now = $derived(machines?.filter(({ state }) => !hasEnded(state)));
	const accepted = $derived(now?.filter(({ accepted_risk }) => accepted_risk).length ?? 0);
	const canAccept = $derived(session.canAcceptRisk && now !== undefined && accepted < now.length);
	const first = $derived(now?.map(({ since }) => since).sort()[0]);
	/** Only when the Machines differ, or when none has it any more. Else the fix says the same. */
	const states = $derived.by(() => {
		if (!one) return '';
		const differ = Object.values(one.states).filter(Boolean).length > 1;
		return differ || !one.machine_count ? statesInWords(one.states) : '';
	});

	function openForm() {
		const query = queryOf(readFilter(page.url.searchParams));
		const path = `findings/${id}/accept` as const;
		goto(resolve(query ? (`${path}?${query}` as const) : path), { reset: false });
	}
</script>

{#snippet fact(name: string, value: string)}
	<div class="border-t border-rule py-row-y-wide first:border-t-0 sm:flex sm:gap-4">
		<dt class="shrink-0 text-text-2 sm:w-24">{name}</dt>
		<dd class="min-w-0 wrap-anywhere">{value}</dd>
	</div>
{/snippet}

<!-- The width of the detail decides, and not the one of the window, because the list is beside it. -->
<div class="@container">
	<div class="grid gap-y-9 @min-[36rem]:grid-cols-2">
		<div class="min-w-0 @min-[36rem]:pr-7" aria-busy={detail.isAsking && !one}>
			{#if one}
				<p class="mt-6 flex flex-wrap items-center gap-x-4 gap-y-2">
					<Severity severity={one.severity} />
					{#if one.is_exploited}<ExploitedPill />{/if}
				</p>
			{/if}
			<Description {id} />
			{#if one}
				<dl class="mt-5">
					{@render fact(words.packages, one.source_packages.join(', '))}
					{#if one.score !== null}{@render fact(words.score, one.score.toFixed(1))}{/if}
					{#if states}{@render fact(words.states, states)}{/if}
					{#if one.machine_count}{@render fact(words.fix, stepsInWords(one.fixes))}{/if}
					{#if now && accepted}
						{@render fact(riskWords.chip, riskWords.on(accepted, now.length))}
					{/if}
					{@render fact(
						words.foundOn,
						words.foundOnMachines(now?.length ?? one.machine_count, first)
					)}
				</dl>
				{#if canAccept}
					<Button variant="secondary" class="mt-5" onclick={openForm}>
						{riskWords.form.title}
					</Button>
				{/if}
				{#if one.acceptances.length}
					<Acceptances {id} acceptances={one.acceptances} askAgain={affected.renew} />
				{/if}
				<h3 id="vendors" class="mt-7 text-cell-heading">{words.vendors}</h3>
				{#if one.vendors.length}
					<!-- Safari takes the list role from a list without markers, and a screen reader then names no list. -->
					<ul role="list" aria-labelledby="vendors" class="mt-2">
						{#each one.vendors as { vendor, severity, score, machine_count } (vendor)}
							<li class="border-t border-rule py-row-y-wide first:border-t-0">
								<p class="text-row-title">{browseWords.vendors[vendor]}</p>
								<p
									class="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1.5 text-second-line text-text-2"
								>
									<Severity {severity} />
									{#if score !== null}<span>{findingWords.score(score)}</span>{/if}
									<span>{browseWords.machines(machine_count)}</span>
								</p>
							</li>
						{/each}
					</ul>
				{:else}
					<p class="mt-3 max-w-[58ch] text-text-2">{words.noVendors}</p>
				{/if}
			{:else if detail.failures}
				<Failure
					words={words.failed}
					failures={detail.failures}
					isAsking={detail.isAsking}
					ask={detail.ask}
				/>
			{:else}
				<Skeleton rows={4} />
			{/if}
		</div>
		<div
			bind:this={affected.box}
			aria-busy={affected.isAsking && !machines}
			class="min-w-0 @min-[36rem]:border-l @min-[36rem]:border-rule @min-[36rem]:pl-7"
		>
			<FirstMachines {id} answer={affected} />
		</div>
	</div>
</div>
