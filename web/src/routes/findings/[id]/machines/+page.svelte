<!-- The tab Machines of a CVE. -->
<script lang="ts">
	import { page } from '$app/state';
	import Machines from './Machines.svelte';
</script>

<Machines id={page.params.id ?? ''} />
