// The titles of the pages.
export const PAGE_TITLE = 'page-title';
export const DETAIL_TITLE = 'detail-title';

type TitleId = typeof PAGE_TITLE | typeof DETAIL_TITLE;

/** Moves the focus to the first of these titles that the window shows. */
export function focusTitle(...ids: TitleId[]): void {
	ids
		.map((id) => document.getElementById(id))
		.find((title) => title?.checkVisibility())
		?.focus();
}

/** False for `body`, for a control that became hidden, and for a column that only a skip link reaches. */
export function isControlFocused(): boolean {
	const focused = document.activeElement;
	return focused instanceof HTMLElement && focused.tabIndex >= 0 && focused.checkVisibility();
}
