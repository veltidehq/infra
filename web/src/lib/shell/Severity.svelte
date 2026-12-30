<!-- The severity in the word of the vendor, with bars, because a colour alone says nothing. -->
<script lang="ts" module>
	import type { Finding } from '#lib/api/client.js';

	/** The number of bars with the full colour, and the colour. Unknown has no bar, so it never looks like Low. */
	const looks: Record<Finding['severity'], { lit: number; colour: string }> = {
		critical: { lit: 4, colour: 'text-clay' },
		high: { lit: 3, colour: 'text-amber' },
		medium: { lit: 2, colour: 'text-slate' },
		low: { lit: 1, colour: 'text-forest-ink' },
		negligible: { lit: 0, colour: 'text-text-3' },
		unknown: { lit: 0, colour: 'text-text-3' }
	};
</script>

<script lang="ts">
	import { findingWords as words } from '#lib/finding-words.js';

	let { severity, isHeading = false }: { severity: Finding['severity']; isHeading?: boolean } =
		$props();
	const look = $derived(looks[severity]);
</script>

<span
	class={[
		'inline-flex items-center lg:group-aria-[current]:text-sage-hi',
		isHeading ? 'gap-2.5' : ['gap-[7px] text-label', look.colour]
	]}
>
	<span aria-hidden="true" class={['inline-flex shrink-0 items-center gap-0.5', look.colour]}>
		{#each { length: 4 }, bar (bar)}
			<i
				class={[
					'rounded-[1px] bg-current forced-colors:bg-[CanvasText]',
					isHeading ? 'h-[15px] w-[5px]' : 'h-[11px] w-1',
					bar >= look.lit && 'opacity-[0.22]'
				]}
			></i>
		{/each}
	</span>
	{words.groups[severity]}
</span>
