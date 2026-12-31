<!-- A table with facts of a Machine, in a box of its own that scrolls. -->
<script lang="ts">
	interface Props {
		title: string;
		/** Sentences about what is missing. */
		notes: (string | undefined)[];
		columns: string[];
		/** The first cell names its row. `undefined` when nobody knows the rows. */
		rows: string[][] | undefined;
		/** In place of a table without rows. */
		none: string;
		/** The last column has sentences, which can be long. */
		hasSentences?: boolean;
	}
	let { title, notes, columns, rows, none, hasSentences = false }: Props = $props();
	const titleId = $props.id();
</script>

<h3 id={titleId} class="mt-8 text-cell-heading">{title}</h3>
{#each notes as note, place (place)}
	{#if note}<p class="mt-2 max-w-[58ch] text-text-2">{note}</p>{/if}
{/each}
{#if rows?.length}
	<!-- NOTE: the box can get the focus, because without a mouse only the arrow keys scroll it. -->
	<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
	<div
		role="region"
		aria-labelledby={titleId}
		tabindex="0"
		class="mt-3 max-h-[60vh] overflow-auto rounded-sm border border-rule -outline-offset-2"
	>
		<table
			aria-labelledby={titleId}
			class="w-full bg-canvas text-left text-second-line whitespace-nowrap"
		>
			<thead class="sticky top-0 bg-paper text-meta text-text-2">
				<tr>
					{#each columns as column (column)}
						<th scope="col" class="px-4 py-2 font-medium">{column}</th>
					{/each}
				</tr>
			</thead>
			<tbody>
				<!-- The key is the place, because a hostile report can repeat a name. -->
				{#each rows as [name, ...cells], place (place)}
					<tr class="border-t border-rule align-top">
						<th scope="row" class="px-4 py-table-cell-y font-medium">{name}</th>
						{#each cells as cell, column (column)}
							<td
								class={[
									'px-4 py-table-cell-y text-text-2',
									hasSentences &&
										column === cells.length - 1 &&
										'min-w-56 wrap-anywhere whitespace-normal'
								]}
							>
								{cell}
							</td>
						{/each}
					</tr>
				{/each}
			</tbody>
		</table>
	</div>
{:else if rows && !notes.some(Boolean)}
	<p class="mt-2 text-text-2">{none}</p>
{/if}
