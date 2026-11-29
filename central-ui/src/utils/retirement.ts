import type { Cell, CellRetirement, CellStatus, Region } from '../types';

/** What an operator is told of a cell that is being deleted with its answers handed to an heir (`DELETE /configuration/cells`). */

/** The closed list of failure codes central records on a retirement, by what they mean for the operator; the job tries again by itself. */
export const RETIREMENT_FAILURES: Record<string, string> = {
  cell_unavailable: 'The cell did not answer.',
  heir_unavailable: 'The heir did not answer.',
  export_failed: 'The cell could not hand its answers over.',
  import_failed: 'The heir did not take the answers.',
  delete_failed: 'The cell could not be deleted after the answers were copied.',
};

/** The label of a failure code; a code this console does not know is shown as a failure without the code, never as the code itself. */
export const retirementFailureText = (code: string | null | undefined): string =>
  code ? RETIREMENT_FAILURES[code] ?? 'The retirement failed.' : '';

/** `120 of 400 copied`, or `120 copied` while the total is not counted yet. */
export function retirementProgressText(retirement: Pick<CellRetirement, 'copied' | 'total'>): string {
  return retirement.total === null ? `${retirement.copied} copied` : `${retirement.copied} of ${retirement.total} copied`;
}

/** 0 to 100, or `null` when the total is not known (or there is nothing to copy, which is done). */
export function retirementPercent(retirement: Pick<CellRetirement, 'copied' | 'total'>): number | null {
  if (retirement.total === null) return null;
  if (retirement.total <= 0) return 100;
  return Math.min(100, Math.max(0, Math.floor((retirement.copied / retirement.total) * 100)));
}

/** The cells that may be the heir of `cell`: the other cells of its partition that are not themselves being retired. */
export function heirCandidates(cell: Cell, cells: CellStatus[], regions: Region[]): CellStatus[] {
  const partitionOf = (other: Cell) => regions.find(region => region.id === other.regionId)?.partitionId;
  const partition = partitionOf(cell);
  return cells.filter(other => other.id !== cell.id && !other.retirement && partition !== undefined && partitionOf(other) === partition);
}

/** What an operator is told of a refusal of the delete, from the body (`{"error": code, "settings": [...]}`); `undefined` for any other. */
export function retirementRefusalText(details: unknown): string | undefined {
  if (!details || typeof details !== 'object') return undefined;
  const { error } = details as { error?: unknown };
  switch (error) {
    case 'cell_unavailable': return 'The cell or its heir did not say what it is configured with, so nothing is started. Try again when it answers.';
    default: return undefined;
  }
}
