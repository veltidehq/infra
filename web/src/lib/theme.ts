// Reads and changes the theme, and saves it in the browser.
export type Theme = 'light' | 'dark';

export function currentTheme(): Theme {
	return document.documentElement.classList.contains('dark') ? 'dark' : 'light';
}

/** Changes the theme at once. The result says whether the browser saved it for the next load. */
export function changeTheme(theme: Theme): boolean {
	document.documentElement.classList.toggle('dark', theme === 'dark');
	try {
		// NOTE: static/theme.js reads this key.
		localStorage.setItem('infra-theme', theme);
		return true;
	} catch {
		return false;
	}
}
