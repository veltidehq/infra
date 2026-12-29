<!-- The main navigation: an icon rail or a sidebar. -->
<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import type { Session } from '#lib/api/client.js';
	import { text } from '#lib/text.js';
	import * as Tooltip from '#lib/ui/tooltip/index.js';
	import Icon from './Icon.svelte';
	import UserMenu from './UserMenu.svelte';
	import Wordmark from './Wordmark.svelte';

	interface Props {
		/** Without an answer about the session, there is no user menu. */
		session: Session | undefined;
		/** How many Machines need a check. */
		machinesToCheck: number;
		onsignout: () => void;
	}
	let { session, machinesToCheck, onsignout }: Props = $props();

	const items = [
		{ path: '/', icon: 'home', label: text.home.title },
		{ path: '/machines', icon: 'machines', label: text.machines.title },
		{ path: '/history', icon: 'clock', label: text.history.title },
		{ path: '/settings', icon: 'settings', label: text.settings.title }
	] as const;

	/** The only item with a badge now. */
	const badgeOf = (path: string) => (path === '/machines' ? machinesToCheck : 0);

	function current(path: string): 'page' | 'true' | undefined {
		if (page.url.pathname === path) return 'page';
		return path !== '/' && page.url.pathname.startsWith(`${path}/`) ? 'true' : undefined;
	}
</script>

<nav
	aria-label={text.navigation}
	class="sticky top-0 flex h-dvh w-rail shrink-0 flex-col overflow-y-auto bg-ink low:static low:h-auto text-side-text xl:w-sidebar"
>
	<div class="flex items-center gap-[11px] px-[22px] pt-[30px] pb-6 xl:px-7">
		<Wordmark class="max-xl:sr-only" />
	</div>
	<Tooltip.Provider>
		<ul>
			{#each items as item (item.path)}
				{const badge = $derived(badgeOf(item.path))}
				{const name = $derived(
					badge ? `${item.label}, ${text.machines.toCheck(badge)}` : item.label
				)}
				<li
					class={item.path === '/settings'
						? 'mt-3 pt-3 before:mx-5 before:mb-3 before:block before:border-t before:border-ink-line xl:before:mx-7'
						: undefined}
				>
					<Tooltip.Root>
						<Tooltip.Trigger>
							{#snippet child({ props })}
								<!-- The link already has these words as its name, so no description repeats them. -->
								<a
									{...props}
									type={undefined}
									aria-describedby={undefined}
									href="{resolve(item.path)}{badge ? '?state=to-check' : ''}"
									aria-label={badge ? name : undefined}
									aria-current={current(item.path)}
									class="relative flex min-h-nav-item items-center gap-3.5 px-[26px] -outline-offset-2 outline-lime duration-160 hover:bg-ink-2 hover:text-on-ink aria-[current]:bg-lime aria-[current]:font-semibold aria-[current]:text-ink aria-[current]:outline-ink motion-safe:transition-colors xl:px-7"
								>
									<Icon name={item.icon} />
									<span class="max-xl:sr-only">{item.label}</span>
									{#if badge}
										<!-- High contrast mode replaces the colour of the words here and not the one behind them. -->
										<span
											aria-hidden="true"
											class="min-w-5 rounded-pill bg-ink-2 px-1.5 text-center text-meta font-semibold text-lime max-xl:absolute max-xl:top-1.5 max-xl:right-3 xl:ml-auto forced-colors:border forced-colors:bg-transparent"
										>
											{badge}
										</span>
									{/if}
								</a>
							{/snippet}
						</Tooltip.Trigger>
						<Tooltip.Content side="right" sideOffset={8} class="xl:hidden">
							{name}
						</Tooltip.Content>
					</Tooltip.Root>
				</li>
			{/each}
		</ul>
	</Tooltip.Provider>
	{#if session}
		<UserMenu {session} {onsignout} />
	{/if}
</nav>
