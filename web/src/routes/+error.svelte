<!-- The page for each error of the router. -->
<script lang="ts">
	import { page } from '$app/state';
	import ErrorPage from '#lib/shell/ErrorPage.svelte';
	import { text } from '#lib/text.js';
</script>

<ErrorPage words={page.status === 404 ? text.notFound : text.pageFailed} />
