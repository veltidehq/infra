<!-- The tab Overview of a CVE. -->
<script lang="ts">
	import { page } from '$app/state';
	import Overview from './Overview.svelte';
</script>

<Overview id={page.params.id ?? ''} />
