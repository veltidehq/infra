// A key press that a person still holds after the focus moved to another control.

/** The keyboard repeats a held Enter on the control that gets the focus, and it would press that one too. */
export function ignoreHeldEnter(event: KeyboardEvent) {
	if (event.repeat && event.key === 'Enter') event.preventDefault();
}
