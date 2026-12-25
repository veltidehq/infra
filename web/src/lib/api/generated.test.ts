// Test that the generated client is the one of `api/openapi.yaml`.
import openapiTS, { astToString, COMMENT_HEADER } from 'openapi-typescript';
import { expect, test } from 'vitest';
import contract from '../../../../api/openapi.yaml?raw';
import generated from './generated/schema.d.ts?raw';

test('the generated client is the one of api/openapi.yaml', async () => {
	const expected = COMMENT_HEADER + astToString(await openapiTS(contract));
	expect(generated, 'run `npm run generate` in web/').toBe(expected);
});
