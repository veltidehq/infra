<!-- The tooltip trigger, from shadcn-svelte with our tokens. -->
<script lang="ts" generics="T = never">
	import { Tooltip as TooltipPrimitive } from 'bits-ui';

	let { ref = $bindable(null), ...restProps }: TooltipPrimitive.TriggerProps<T> = $props();
</script>

<TooltipPrimitive.Trigger bind:ref data-slot="tooltip-trigger" {...restProps} />
