<!-- Words about old data, with an icon, because a colour alone says nothing. -->
<script lang="ts">
	import Icon from './Icon.svelte';

	interface Props {
		words: string;
		/** One line, with an ellipsis when it is too long. */
		isCut?: boolean;
	}
	let { words, isCut = false }: Props = $props();
</script>

<span class="flex items-start gap-1.5 text-meta text-amber lg:group-aria-[current]:text-sage-hi">
	<Icon name="clock" class="mt-[3px] size-[13px]" />
	<span class={['min-w-0', isCut && 'truncate']}>{words}</span>
</span>
