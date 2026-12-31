<!-- The icons of the interface, by name. -->
<script lang="ts" module>
	const paths = {
		home: 'M3.5 10.5 12 3.5l8.5 7V20a1 1 0 0 1-1 1H15v-6H9v6H4.5a1 1 0 0 1-1-1z',
		machines: 'M4 4.5h16V11H4zM4 13h16v6.5H4zM7.5 7.75h.01M7.5 16.25h.01',
		settings:
			'M4 7h9M17 7h3M4 17h3M11 17h9M17 7a2 2 0 1 1-4 0 2 2 0 0 1 4 0zM11 17a2 2 0 1 1-4 0 2 2 0 0 1 4 0z',
		clock: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 7v5.5l3.5 2',
		question:
			'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM9.4 9.6a2.6 2.6 0 1 1 3.8 2.3c-.8.4-1.2 1-1.2 1.9M12 16.75h.01',
		triangle: 'M12 4 2.8 20h18.4zM12 10v4.5M12 17.25h.01',
		person: 'M12 11.5a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4.5 20.5c.6-3.8 3.6-6 7.5-6s6.9 2.2 7.5 6',
		back: 'm14.5 6-6 6 6 6',
		next: 'm9.5 6 6 6-6 6',
		up: 'm6 14.5 6-6 6 6',
		down: 'm6 9.5 6 6 6-6',
		eye: 'M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12zM12 14.75a2.75 2.75 0 1 0 0-5.5 2.75 2.75 0 0 0 0 5.5z',
		plus: 'M12 5.5v13M5.5 12h13',
		minus: 'M5.5 12h13',
		pulse: 'M3 12h4l2.5-6 5 12 2.5-6h4',
		open: 'M12 19.5a7.5 7.5 0 1 0 0-15 7.5 7.5 0 0 0 0 15z',
		tick: 'm5 12.5 4.5 4.5L19 7.5',
		shield: 'M12 3.5 5 6v5.5c0 4.4 2.9 7.6 7 9 4.1-1.4 7-4.6 7-9V6zM8.75 12l2.4 2.4 4.1-4.3',
		restart: 'M20 11A8 8 0 0 0 5.7 7L4 9M4 4v5h5M4 13a8 8 0 0 0 14.3 4l1.7-2M20 20v-5h-5',
		flag: 'M6 21V4M6 4.5h11.5l-2.75 4 2.75 4H6',
		unplugged: 'M9 7.5V4M15 7.5V4M6.5 7.5h11V11a5.5 5.5 0 0 1-11 0zM12 16.5V20M3.5 3.5l17 17'
	};

	export type IconName = keyof typeof paths;
</script>

<script lang="ts">
	let { name, class: className = 'size-5' }: { name: IconName; class?: string } = $props();
</script>

<svg
	viewBox="0 0 24 24"
	class={['shrink-0', className]}
	fill="none"
	stroke="currentColor"
	stroke-width="1.75"
	stroke-linecap="round"
	stroke-linejoin="round"
	aria-hidden="true"
>
	<path d={paths[name]} />
</svg>
