<!-- Sends a person who has a session from `/sign-in` to Home. -->
<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';

	// The layout shows the sign-in page at each address, and this page only to a person with a session.
	onMount(() => {
		goto(resolve('/'), { replaceState: true });
	});
</script>
