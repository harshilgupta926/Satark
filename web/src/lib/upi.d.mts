export type UpiField = 'pa' | 'pn' | 'am' | 'mc' | 'tn' | 'tr' | 'tid' | 'cu' | 'mode' | 'purpose' | 'url';
export interface UpiParsed {
  ok: boolean;
  raw: string;
  action: string;
  fields: Partial<Record<UpiField, string>>;
  extra: Record<string, string>;
  problems: string[];
  vpa: { address: string; user: string; handle: string } | null;
}
export interface UpiWarning {
  id: 'you-pay' | 'receive-lure' | 'identity-mismatch' | 'malformed' | 'large-amount' | 'preset-amount' | 'unknown-handle';
  severity: 'high' | 'caution';
  title: string;
  detail: string;
}
export const UPI_FIELDS: readonly UpiField[];
export const LARGE_AMOUNT_INR: number;
export function isUpiUri(text: unknown): boolean;
export function parseUpiUri(text: unknown): UpiParsed;
export function presetAmount(parsed: UpiParsed): number | null;
export function formatInr(amount: number): string;
export function claimedIdentity(name: unknown): { kind: 'brand' | 'government'; name: string } | null;
export function upiWarnings(parsed: UpiParsed): UpiWarning[];
export function hasScamSigns(warnings: UpiWarning[]): boolean;
export function inspectUpi(text: unknown): { parsed: UpiParsed; warnings: UpiWarning[]; scamSigns: boolean };
