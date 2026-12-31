<!-- The detail of one CVE. Another CVE is another page, so that no fact of the one before stays. -->
<script lang="ts">
	import { page } from '$app/state';
	import VulnerabilityFrame from './VulnerabilityFrame.svelte';

	let { children } = $props();
</script>

{#key page.params.id}
	<VulnerabilityFrame id={page.params.id ?? ''} {children} />
{/key}
