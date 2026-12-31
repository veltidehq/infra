<!-- The place of rows that are on their way. -->
<script lang="ts">
	let { rows }: { rows: number } = $props();
</script>

<div aria-hidden="true" class="mt-6">
	{#each { length: rows }, row (row)}
		<div class="border-t border-rule py-row-y-wide first:border-t-0">
			<div class="h-5 w-64 max-w-full rounded-sm bg-chip"></div>
		</div>
	{/each}
</div>
