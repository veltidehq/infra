<!-- Words about a problem that a person must solve, with an icon, because a colour alone says nothing. -->
<script lang="ts">
	import Icon from './Icon.svelte';

	let { words }: { words: string } = $props();
</script>

<span
	class="flex items-start gap-1.5 text-meta font-medium text-clay lg:group-aria-[current]:text-sage-hi"
>
	<Icon name="triangle" class="mt-[3px] size-[13px]" />
	<span class="min-w-0">{words}</span>
</span>
