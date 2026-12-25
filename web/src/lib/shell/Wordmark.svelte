<!-- The mark and the name of Infra. -->
<script lang="ts">
	import { text } from '#lib/text.js';

	let { class: className }: { class?: string } = $props();
</script>

<svg viewBox="0 0 24 24" class="size-7 shrink-0" aria-hidden="true">
	<path class="fill-lime" d="M12 2.2 4 5.2v6.3c0 5 3.4 8.8 8 10.3 4.6-1.5 8-5.3 8-10.3V5.2z" />
	<path
		class="fill-none stroke-ink"
		stroke-width="1.6"
		stroke-linecap="round"
		d="M8.2 15.6c0-4.4 3-7.3 7.6-7.3 0 4.5-3 7.4-7.3 7.4M8.2 15.6c1.3-2.2 3-3.8 5-4.8"
	/>
</svg>
<span class={['font-wordmark text-wordmark text-on-ink italic', className]}>
	{text.product}<span class="text-side-muted" aria-hidden="true">.</span>
</span>
