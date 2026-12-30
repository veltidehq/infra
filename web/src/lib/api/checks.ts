// The small checks of an answer, from which `client.ts` and `finding-checks.ts` make the ones of a whole answer.
export const isObject = (data: unknown): data is Record<string, unknown> =>
	typeof data === 'object' && data !== null;

export const isWordOf = (words: Record<string, true>, data: unknown) =>
	typeof data === 'string' && Object.hasOwn(words, data);
export const isTextOrNull = (data: unknown) => data === null || typeof data === 'string';
export const isTime = (data: unknown) =>
	typeof data === 'string' && !Number.isNaN(Date.parse(data));

export const isListOrNull = (isItem: (data: unknown) => boolean, data: unknown) =>
	data === null || (Array.isArray(data) && data.every(isItem));
export const hasTexts = (data: unknown, ...names: string[]): data is Record<string, unknown> =>
	isObject(data) && names.every((name) => typeof data[name] === 'string');
export const isCount = (data: unknown) => Number.isInteger(data) && Number(data) >= 0;
export const isListOf = (isItem: (data: unknown) => boolean, data: unknown) =>
	Array.isArray(data) && data.every(isItem);
