<!-- The menu with the person, the role and Sign out. -->
<script lang="ts">
	import type { Session } from '#lib/api/client.js';
	import { text } from '#lib/text.js';
	import * as DropdownMenu from '#lib/ui/dropdown-menu/index.js';
	import Icon from './Icon.svelte';

	let { session, onsignout }: { session: Session; onsignout: () => void } = $props();
	const account = $derived(text.userMenu.accounts[session.account]);
	const roles = $derived(session.roles.map((role) => text.userMenu.roles[role]).join(', '));
</script>

<DropdownMenu.Root>
	<DropdownMenu.Trigger
		class="mt-auto flex w-full shrink-0 cursor-pointer items-center gap-3 px-4 py-5 text-left -outline-offset-2 outline-lime duration-160 hover:bg-ink-2 motion-safe:transition-colors xl:px-7"
	>
		<span
			class="grid size-10 shrink-0 place-items-center rounded-pill bg-linear-135 from-forest-3 to-forest text-on-forest"
		>
			<Icon name="person" />
		</span>
		<span class="min-w-0 max-xl:sr-only">
			<span class="block truncate text-on-ink">{account}</span>
			<span class="block text-meta text-side-muted">{roles}</span>
		</span>
	</DropdownMenu.Trigger>
	<DropdownMenu.Content side="top" align="start">
		<DropdownMenu.Label>
			<span class="block font-medium text-text">{account}</span>
			<span class="block">{roles}</span>
		</DropdownMenu.Label>
		<DropdownMenu.Item onSelect={onsignout}>{text.userMenu.signOut}</DropdownMenu.Item>
	</DropdownMenu.Content>
</DropdownMenu.Root>
