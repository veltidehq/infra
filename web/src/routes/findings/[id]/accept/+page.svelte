<!-- The tab "Accept the risk" of a CVE, which is there only while it is open. -->
<script lang="ts">
	import { page } from '$app/state';
	import Accept from './Accept.svelte';
</script>

<Accept id={page.params.id ?? ''} />
