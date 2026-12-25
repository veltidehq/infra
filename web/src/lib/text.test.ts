// Test that the page names the program as the image has it.
import { expect, test } from 'vitest';
import dockerfile from '../../../deploy/Dockerfile?raw';
import { text } from './text';

test('the Compose command starts the program of the image', () => {
	const program = /^ENTRYPOINT \["([^"]+)"\]$/m.exec(dockerfile)?.[1];
	expect(program).toBeDefined();
	expect(text.noPassword.composeCommand).toContain(` exec server ${program} set-password`);
});
