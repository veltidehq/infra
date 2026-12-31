<!-- An accepted risk: its chip beside the state, and who accepted it, until when and why. -->
<script lang="ts">
	import type { AcceptedRisk } from '#lib/api/client.js';
	import { riskInWords, riskWords } from '#lib/risk-words.js';
	import StatusChip from './StatusChip.svelte';

	interface Props {
		risk: NonNullable<AcceptedRisk>;
		/** All decisions about the row. The one that ends first is `risk`. */
		count?: number;
	}
	let { risk, count = 1 }: Props = $props();
</script>

<StatusChip icon="flag" words={riskWords.chip} />
<span class="min-w-0 wrap-anywhere">
	{riskInWords(risk)}
	{#if count > 1}<span class="whitespace-nowrap">{riskWords.more(count - 1)}</span>{/if}
</span>
