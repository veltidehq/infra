<!-- The tab History of a CVE. -->
<script lang="ts">
	import { page } from '$app/state';
	import Changes from './Changes.svelte';
</script>

<Changes id={page.params.id ?? ''} />
