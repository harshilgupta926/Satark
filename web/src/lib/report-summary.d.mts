export const REPORT_LINKS: { readonly cybercrime: string; readonly helpline: string; readonly chakshu: string };
export function extractIndicators(text: unknown): { links: string[]; phones: string[]; upiIds: string[] };
export function buildReportSummary(input?: {
  kind?: 'message' | 'qr';
  content?: string;
  verdict?: string;
  signs?: string[];
  upi?: { address?: string; name?: string; amount?: string; note?: string } | null;
  checkedAt?: Date | string | number;
}): string;
export function shouldOfferReport(category: unknown): boolean;
