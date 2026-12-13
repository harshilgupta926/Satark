export type ResponseField = { key: string; label: string; placeholder: string; numeric?: boolean };
export const RESPONSE_ACTIONS: Record<string, { label: string; fields: ResponseField[] }>;
export function actionLabel(action: string): string;
export function buildPayload(action: string, sensorId: string, values: Record<string, string>):
  { payload: Record<string, string | number>; error?: undefined } | { error: string; payload?: undefined };
export function confirmationFor(action: string, sensorId: string, payload: Record<string, unknown>): string;
export function describeTarget(action: string, payload: Record<string, unknown>): string;
