// Joins class names, and knows our type sizes when two classes conflict.
import { type ClassValue, clsx } from 'clsx';
import { extendTailwindMerge } from 'tailwind-merge';

// Without these names, the merge takes a type size such as `text-meta` for a colour and drops it.
const typeSizes = [
	'wordmark',
	'page-title',
	'headline-number',
	'group-heading',
	'detail-title',
	'inspector-title',
	'cell-heading',
	'body',
	'row-title',
	'second-line',
	'meta',
	'button-label',
	'mono-id',
	'mono-small',
	'label'
];
const twMerge = extendTailwindMerge({ extend: { theme: { text: typeSizes } } });

export function cn(...inputs: ClassValue[]): string {
	return twMerge(clsx(inputs));
}

export type WithElementRef<T, U extends HTMLElement = HTMLElement> = T & { ref?: U | null };
