<!-- The page of one Machine. Another Machine is another Overview, so that no fact of the one before stays. -->
<script lang="ts">
	import { page } from '$app/state';
	import Overview from './Overview.svelte';
</script>

{#key page.params.id}
	<Overview id={page.params.id ?? ''} />
{/key}
