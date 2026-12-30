<!-- The tab Updates of a Machine. -->
<script lang="ts">
	import { page } from '$app/state';
	import Updates from './Updates.svelte';
</script>

<Updates id={page.params.id ?? ''} />
