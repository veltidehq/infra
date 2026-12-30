<!-- The page of one Machine. Another Machine is another page, so that no fact of the one before stays. -->
<script lang="ts">
	import { page } from '$app/state';
	import MachineFrame from './MachineFrame.svelte';

	let { children } = $props();
</script>

{#key page.params.id}
	<MachineFrame id={page.params.id ?? ''} {children} />
{/key}
