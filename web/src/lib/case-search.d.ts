export type CaseSearchRow = {
  id: string;
  title: string;
  status: string;
  severity: string;
  assigned_to?: string | null;
};
export function filterCases<T extends CaseSearchRow>(cases: readonly T[], query: string): T[];
