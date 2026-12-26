<!-- One proof to join: who can use it, its end, when it was made and how many Machines used it. -->
<script lang="ts">
	import type { Snippet } from 'svelte';
	import type { JoinProof } from '#lib/api/client.js';
	import { dayAndTimeInWords, momentInWords, text } from '#lib/text.js';

	/** `children` is the withdrawal of a valid proof: its button, or what the button opened. */
	let { proof, children }: { proof: JoinProof; children?: Snippet } = $props();
	const words = text.joining;
	const end = $derived.by(() => {
		if (proof.withdrawn_at !== null) return { label: words.withdrawn, time: proof.withdrawn_at };
		return { label: proof.is_valid ? words.ends : words.ended, time: proof.expires_at };
	});
	/** HTML permits three digits after the second, and the API gives six. */
	const forProgram = (time: string) => new Date(time).toISOString();
</script>

<li class="border-t border-rule py-row-y-wide text-second-line text-text-2">
	<p class="text-row-title text-text">{words.kinds[proof.kind]}</p>
	<p class="mt-1">
		{end.label} <time datetime={forProgram(end.time)}>{momentInWords(end.time)}</time>
	</p>
	<p class="mt-1">
		{words.made}
		<time datetime={forProgram(proof.created_at)}>{dayAndTimeInWords(proof.created_at).day}</time>
	</p>
	<p class="mt-1">{words.machines(proof.machine_count)}</p>
	{@render children?.()}
</li>
