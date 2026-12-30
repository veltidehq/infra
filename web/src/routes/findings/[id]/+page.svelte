<!-- The detail of one CVE. Another CVE is another page, so that no fact of the one before stays. -->
<script lang="ts">
	import { page } from '$app/state';
	import Vulnerability from './Vulnerability.svelte';
</script>

{#key page.params.id}
	<Vulnerability id={page.params.id ?? ''} />
{/key}
