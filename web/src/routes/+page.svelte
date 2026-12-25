<!-- Home. -->
<script lang="ts">
	import Columns from '#lib/shell/Columns.svelte';
	import { text } from '#lib/text.js';

	const { title, summary, detailTitle, detail } = text.home;
</script>

<Columns {title} {summary} {detailTitle}>
	<p class="mt-2.5 max-w-[58ch] text-text-2">{detail}</p>
</Columns>
