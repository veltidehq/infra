<!-- The Overview of a Machine: its facts, the packages that are not assessed, its services and its packages. -->
<script lang="ts">
	import { onMount, tick, untrack } from 'svelte';
	import { type Inventory, type Report, getInventory, refusalOf } from '#lib/api/client.js';
	import { notAssessedSentence } from '#lib/finding-words.js';
	import { getMachineStatus } from '#lib/machines.svelte.js';
	import { hasSystemd, restartInWords, restartWords } from '#lib/restart-words.js';
	import { getSessionStatus } from '#lib/session.svelte.js';
	import StaleText from '#lib/shell/StaleText.svelte';
	import StatusChip from '#lib/shell/StatusChip.svelte';
	import { DETAIL_TITLE, focusTitle } from '#lib/shell/titles.js';
	import { agoInWords, momentInWords, text } from '#lib/text.js';
	import { Button } from '#lib/ui/button/index.js';
	import { getOpenMachine } from '../open-machine.svelte.js';
	import FactTable from './FactTable.svelte';

	let { id }: { id: string } = $props();

	/** The first report comes some seconds after the join, and each further one after an hour. */
	const ASK_EVERY_MS = 4000;
	const ASK_AGAIN_MS = 60_000;

	const session = getSessionStatus();
	const opened = getOpenMachine();
	const machines = getMachineStatus();
	const words = text.machine;
	let inventory = $state.raw<Inventory>();
	let isAsking = $state(false);
	let failures = $state(0);
	let failure = $state<HTMLElement>();
	let askedAt = 0;
	let isAlive = true;

	const report = $derived(inventory?.report);
	/** This Machine in the last list, which knows a new report some seconds before this page has it. */
	const machine = $derived(machines.latest?.find((machine) => machine.id === id));
	/** Somebody removed the Machine, or the list does not have a new one yet. */
	const isGone = $derived(Boolean(machines.latest && !machine));
	/** NOTE: both times are from the Server in one form, so their texts have the order of the times. */
	const isBehind = $derived((machine?.last_reported_at ?? '') > (report?.reported_at ?? ''));
	/** The page can also have a new report before the list. */
	const isAhead = $derived(
		Boolean(machine?.last_reported_at && report) &&
			!isBehind &&
			machine?.last_reported_at !== report?.reported_at
	);
	/** Says that the facts are old. */
	let stale = $state<string>();

	async function ask() {
		if (isAsking) return;
		isAsking = true;
		askedAt = Date.now();
		const answer = await getInventory(id);
		const refusal = refusalOf(answer);
		if (refusal === 'signed_out' || refusal === 'forbidden') await session.ask();
		if (!isAlive) return;
		isAsking = false;
		// The answer to Confirm says itself what comes next, and so does the second try of a lost Yes.
		if (refusal === 'not_found' && !opened.isEnding && !opened.hasLostYes)
			opened.lose(id, Boolean(inventory) || failures > 0);
		if (answer && 'data' in answer) {
			const hadFocus = failure?.contains(document.activeElement);
			inventory = answer.data;
			await tick();
			if (hadFocus) focusTitle(DETAIL_TITLE);
		}
		// With facts, the page keeps them with their time, and the band of the layout says that Infra is away.
		else if (!inventory) failures += 1;
	}

	/** After a first answer that failed, only a person asks again. */
	function askAgain() {
		const isDue = !report || isBehind || isGone || Date.now() - askedAt >= ASK_AGAIN_MS;
		if (inventory && isDue && document.visibilityState === 'visible') ask();
	}

	/** Why this part is missing, or nothing when it is there. */
	function missing(report: Report, part: Report['gaps'][number]['part']): string | undefined {
		const gap = report.gaps.find((gap) => gap.part === part);
		if (!gap) return undefined;
		const isOriginKnown = report.packages?.some((one) => one.origins.length);
		return words.missing(part === 'updates' && isOriginKnown ? 'onlyUpdates' : part, gap.reason);
	}

	const facts = $derived.by(() => {
		if (!report) return [];
		const { system, managed_node, repository_version } = report;
		const facts: { name: string; value: string | undefined; time?: string; note?: string }[] = [
			{ name: words.system, value: `${system.name} (${system.architecture})` },
			{ name: words.kernel, value: report.running_kernel },
			{ name: words.nextKernel, value: report.next_kernel ?? missing(report, 'next_kernel') },
			...(report.other_kernels.length
				? [
						{
							name: words.otherKernels,
							value: report.other_kernels.join(', '),
							note: words.otherKernelsNote
						}
					]
				: []),
			{
				name: words.lastReport,
				value: momentInWords(report.reported_at),
				time: report.reported_at
			},
			...(machine
				? [{ name: words.joined, value: momentInWords(machine.joined_at), time: machine.joined_at }]
				: []),
			{ name: words.agentVersion, value: report.agent_version },
			{ name: words.virtualMachines, value: words.running(report.virtual_machines) }
		];
		if (repository_version) {
			facts.push({ name: words.repositoryVersion, value: words.lockedTo(repository_version) });
		}
		if (managed_node) facts.push({ name: words.managedNode, value: words.clouds[managed_node] });
		return facts;
	});
	/** The Inventory knows the packages of others, and the last evaluation those of the vendor without an answer. */
	const notAssessed = $derived([
		...(report?.not_assessed ?? []),
		...(machine?.assessment.not_assessed ?? [])
	]);
	/** For the old kernel and all old versions together, as the list has it. */
	const restart = $derived(machine?.assessment.restart);
	const oldVersions = $derived(
		report?.old_versions?.map(({ package: name, version, restart }) => [
			name,
			version ?? restartWords.table.unknownVersion,
			restartInWords(restart, true)
		])
	);
	const services = $derived(
		report?.services?.map(({ name, state, sub_state }) => [name, `${state} (${sub_state})`])
	);
	const packages = $derived.by(() => {
		const { packages, snaps } = report ?? {};
		if (!packages && !snaps) return undefined;
		const rows = packages?.map((one) => [
			one.name,
			one.version,
			one.offered_version ?? '',
			one.architecture,
			one.source,
			one.origins.map((origin) => origin || words.unnamedOrigin).join(', ') || words.noOrigin,
			[
				one.is_held && words.held,
				one.module_stream && words.moduleStream(one.module_stream),
				one.not_assessed && words.gaps[one.not_assessed]
			]
				.filter(Boolean)
				.join('. ')
		]);
		const snapRows = snaps?.map(({ name, version }) => [
			name,
			version,
			'',
			'',
			'',
			words.snap,
			words.gaps.snap
		]);
		return [...(rows ?? []), ...(snapRows ?? [])];
	});

	$effect.pre(() => {
		if (!machine) return;
		const { is_reporting, seconds_since_report } = machine;
		if (is_reporting || isAhead) {
			// The line goes away together with the old facts.
			if (!isBehind) stale = undefined;
		} else if (seconds_since_report !== null) {
			stale = words.stale(agoInWords(seconds_since_report));
		} else {
			// The list does not know a report from before the upgrade that added its time.
			stale = report ? words.stale(momentInWords(report.reported_at)) : words.neverReported;
		}
	});
	$effect(() => {
		if (isBehind) untrack(askAgain);
	});
	$effect(() => {
		if (isGone && !opened.isEnding) untrack(ask);
	});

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

<div aria-busy={isAsking && !inventory}>
	{#if inventory && stale}
		<p class="mt-5 max-w-[58ch]"><StaleText words={stale} /></p>
	{/if}
	{#if report}
		{#if restart}
			<div class="mt-5 flex max-w-[58ch] flex-wrap items-center gap-x-3 gap-y-2">
				<StatusChip icon="restart" words={restartWords.state} />
				<p class="min-w-0 wrap-anywhere">{restartInWords(restart)}.</p>
			</div>
		{/if}
		{#if report.cannot_update}
			<p class="mt-5 max-w-[58ch]">{words.cannotUpdate[report.cannot_update]}</p>
		{/if}
		<dl class="mt-5 grid sm:grid-cols-[max-content_1fr]">
			{#each facts as { name, value, time, note } (name)}
				<dt class="border-rule pt-3 text-text-2 sm:border-t sm:pr-8 sm:pb-3">{name}</dt>
				<dd class="border-rule pb-3 wrap-anywhere max-sm:border-b sm:border-t sm:pt-3">
					<!-- HTML permits three digits after the second, and the API gives six. -->
					{#if time}<time datetime={new Date(time).toISOString()}>{value}</time>{:else}{value}{/if}
					{#if note}<span class="block text-text-2">{note}</span>{/if}
				</dd>
			{/each}
		</dl>
		{#if notAssessed.length}
			<p class="mt-5 max-w-[58ch]">{notAssessedSentence(notAssessed)}</p>
		{/if}
		<FactTable
			title={restartWords.table.title}
			notes={[
				missing(report, 'old_versions'),
				hasSystemd(report.old_versions ?? []) ? restartWords.table.systemd : undefined
			]}
			columns={restartWords.table.columns}
			rows={oldVersions}
			none={restartWords.table.none}
			hasSentences
		/>
		<FactTable
			title={words.services}
			notes={[missing(report, 'services')]}
			columns={words.serviceColumns}
			rows={services}
			none={words.noServices}
		/>
		<FactTable
			title={words.packages}
			notes={[
				missing(report, 'packages'),
				report.packages ? missing(report, 'updates') : undefined,
				missing(report, 'snaps')
			]}
			columns={words.packageColumns}
			rows={packages}
			none={words.noPackages}
		/>
	{:else if inventory}
		{#if !stale}
			<!-- In a conflict, Infra takes no first report. -->
			{#if !machine?.conflict_since}
				<p class="mt-2.5 max-w-[58ch] text-text-2">{words.noReport}</p>
			{/if}
		{:else if machine}
			<p class="mt-2.5 text-text-2">{words.joinedOn(momentInWords(machine.joined_at))}</p>
		{/if}
	{:else if failures}
		<div
			bind:this={failure}
			class="mt-5 flex flex-wrap items-center gap-x-6 gap-y-3 bg-clay-wash px-list-gutter py-[18px]"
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
		<div aria-hidden="true" class="mt-5">
			{#each { length: 6 }, row (row)}
				<div class="border-t border-rule py-3">
					<div class="h-5 w-64 max-w-full rounded-sm bg-chip"></div>
				</div>
			{/each}
		</div>
	{/if}
</div>
