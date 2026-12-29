<!-- Words about old data, with an icon, because a colour alone says nothing. -->
<script lang="ts">
	import Icon from './Icon.svelte';

	let { words }: { words: string } = $props();
</script>

<span class="flex items-start gap-1.5 text-meta text-amber lg:group-aria-[current]:text-sage-hi">
	<Icon name="clock" class="mt-[3px] size-[13px]" />
	<span class="min-w-0">{words}</span>
</span>
