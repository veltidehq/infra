<!-- A state with its icon and its word. It never has a colour, so that no state looks good or bad. -->
<script lang="ts">
	import Icon, { type IconName } from './Icon.svelte';

	let { icon, words }: { icon: IconName; words: string } = $props();
</script>

<span
	class="inline-flex items-center gap-1.5 rounded-sm bg-chip px-2 py-1 text-meta text-text-2 lg:group-aria-[current]:bg-sel-chip lg:group-aria-[current]:text-sage-hi"
>
	<Icon name={icon} class="size-3" />
	{words}
</span>
