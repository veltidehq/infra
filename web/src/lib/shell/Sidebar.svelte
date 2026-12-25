<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import { text } from '#lib/text.js';
	import * as Tooltip from '#lib/ui/tooltip/index.js';
	import Icon from './Icon.svelte';

	const items = [
		{ path: '/', icon: 'home', label: text.home.title },
		{ path: '/settings', icon: 'settings', label: text.settings.title }
	] as const;

	function current(path: string): 'page' | 'true' | undefined {
		if (page.url.pathname === path) return 'page';
		return path !== '/' && page.url.pathname.startsWith(`${path}/`) ? 'true' : undefined;
	}
</script>

<nav
	aria-label={text.navigation}
	class="sticky top-0 h-dvh w-rail shrink-0 overflow-y-auto bg-ink low:static low:h-auto text-side-text xl:w-sidebar"
>
	<div class="flex items-center gap-[11px] px-[22px] pt-[30px] pb-6 text-on-ink xl:px-7">
		<svg viewBox="0 0 24 24" class="size-7 shrink-0" aria-hidden="true">
			<path class="fill-lime" d="M12 2.2 4 5.2v6.3c0 5 3.4 8.8 8 10.3 4.6-1.5 8-5.3 8-10.3V5.2z" />
			<path
				class="fill-none stroke-ink"
				stroke-width="1.6"
				stroke-linecap="round"
				d="M8.2 15.6c0-4.4 3-7.3 7.6-7.3 0 4.5-3 7.4-7.3 7.4M8.2 15.6c1.3-2.2 3-3.8 5-4.8"
			/>
		</svg>
		<span class="font-wordmark text-wordmark italic max-xl:sr-only">
			{text.product}<span class="text-side-muted" aria-hidden="true">.</span>
		</span>
	</div>
	<Tooltip.Provider>
		<ul>
			{#each items as item (item.path)}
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
									href={resolve(item.path)}
									aria-current={current(item.path)}
									class="flex min-h-nav-item items-center gap-3.5 px-[26px] -outline-offset-2 outline-lime duration-160 hover:bg-ink-2 hover:text-on-ink aria-[current]:bg-lime aria-[current]:font-semibold aria-[current]:text-ink aria-[current]:outline-ink motion-safe:transition-colors xl:px-7"
								>
									<Icon name={item.icon} />
									<span class="max-xl:sr-only">{item.label}</span>
								</a>
							{/snippet}
						</Tooltip.Trigger>
						<Tooltip.Content side="right" sideOffset={8} class="xl:hidden">
							{item.label}
						</Tooltip.Content>
					</Tooltip.Root>
				</li>
			{/each}
		</ul>
	</Tooltip.Provider>
</nav>
