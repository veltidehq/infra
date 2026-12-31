<!-- A part of a CVE that Infra cannot show, with "Try again". -->
<script lang="ts">
	import { findingWords } from '#lib/finding-words.js';
	import { Button } from '#lib/ui/button/index.js';

	interface Props {
		words: string;
		/** Another number for each try that failed. */
		failures: number;
		isAsking: boolean;
		ask: () => void;
	}
	let { words, failures, isAsking, ask }: Props = $props();
</script>

<div class="mt-5 flex flex-wrap items-center gap-x-6 gap-y-3 bg-clay-wash px-list-gutter py-[18px]">
	<!-- A new element makes a screen reader say the sentence again after a try that failed. -->
	{#key failures}
		<p role="alert" class="min-w-0 flex-1 basis-40">{words}</p>
	{/key}
	<Button variant="secondary" onclick={ask} aria-disabled={isAsking}>
		{isAsking ? findingWords.trying : findingWords.tryAgain}
	</Button>
</div>
