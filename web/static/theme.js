// Runs before the first paint, so that a reload in Dark shows no flash of Light. src/lib/theme.ts writes the key.
try {
	document.documentElement.classList.toggle('dark', localStorage.getItem('infra-theme') === 'dark');
} catch {
	// The browser refuses storage, so there is no saved choice and Light stays.
}
