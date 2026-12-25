<!-- The tooltip provider, from shadcn-svelte with our tokens. -->
<script lang="ts">
	import { Tooltip as TooltipPrimitive } from 'bits-ui';

	let { delayDuration = 0, ...restProps }: TooltipPrimitive.ProviderProps = $props();
</script>

<TooltipPrimitive.Provider {delayDuration} {...restProps} />
