<!-- A link inside a sentence or a line, to the list behind a number. -->
<script lang="ts">
	import { resolve } from '$app/paths';
	import type { Link } from './links';

	let { link, words }: { link: Link; words: string } = $props();
</script>

<a
	href="{resolve(link.path)}{link.query && `?${link.query}`}"
	class="inline-flex min-h-6 max-w-full items-center rounded-sm font-medium wrap-anywhere text-forest-ink underline underline-offset-3"
>
	{words}
</a>
