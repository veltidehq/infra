<!-- The confirmation of a withdrawal, in the row of its proof. -->
<script lang="ts">
	import { withdrawJoinProof } from '#lib/api/client.js';
	import Confirmation from '#lib/shell/Confirmation.svelte';
	import { text } from '#lib/text.js';

	interface Props {
		id: string;
		/** The button stays busy until this ends, so that the row does not look valid again. */
		onwithdrawn: () => Promise<void>;
		ontooold: () => void;
		/** After a failure, the list on the page is possibly old. */
		oncancel: (hasFailed: boolean) => void;
	}
	let { id, onwithdrawn, ontooold, oncancel }: Props = $props();

	function takeRefusal(refusal: string): boolean {
		const isTooOld = refusal === 'sign_in_too_old';
		if (isTooOld) ontooold();
		return isTooOld;
	}
</script>

<Confirmation
	words={text.joining.withdrawal}
	send={() => withdrawJoinProof(id)}
	ondone={onwithdrawn}
	onrefused={takeRefusal}
	{oncancel}
/>
