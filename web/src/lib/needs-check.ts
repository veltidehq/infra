// Which Machines the badge counts, and which ones the page Machines shows in the group To check.
import type { Machine } from './api/client.js';

export const needsCheck = (machine: Machine): boolean =>
	!machine.is_reporting ||
	machine.conflict_since !== null ||
	machine.possible_replacement_of !== null;
