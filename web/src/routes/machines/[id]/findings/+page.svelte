<!-- The tab Findings of a Machine. -->
<script lang="ts">
	import { page } from '$app/state';
	import Findings from './Findings.svelte';
</script>

<Findings id={page.params.id ?? ''} />
