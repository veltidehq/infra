<!-- Words only for a screen reader. NOTE: keep it on the page, because a screen reader follows only a region that was there before its text. -->
<script lang="ts" module>
	/** `count` makes each sentence a new element, because the same words again would say nothing. */
	export interface Spoken {
		words: string;
		count: number;
	}
</script>

<script lang="ts">
	let { spoken }: { spoken: Spoken } = $props();
</script>

<p role="status" class="sr-only">
	{#key spoken.count}<span>{spoken.words}</span>{/key}
</p>
