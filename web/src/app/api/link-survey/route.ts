import { NextResponse } from 'next/server';
import { createRateLimiter } from '@/lib/rate-limit.mjs';
import { surveyFetch } from '@/lib/link-survey-fetch.mjs';
import { buildSurveyReport } from '@/lib/link-survey-analysis.mjs';
import { scanBuffer } from '@/lib/file-guard.mjs';
import { scoreHost } from '@/lib/learned-models.mjs';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

// Opening a link makes SATARK's server connect somewhere on the user's behalf, so this route
// has its own, stricter budget than text analysis and a per-instance cap on surveys in flight.
const checkSurveyRateLimit = createRateLimiter({ namespace: 'link-survey', maxRequests: 4 });
const MAX_BODY_BYTES = 8 * 1024;
const MAX_URL_CHARS = 2048;
const MAX_IN_FLIGHT = 4;
let inFlight = 0;

function error(message: string, status: number, extraHeaders: Record<string, string> = {}, code?: string) {
  return NextResponse.json({ error: message, ...(code ? { code } : {}) }, {
    status,
    headers: { 'Cache-Control': 'no-store', ...extraHeaders },
  });
}

async function readBody(request: Request): Promise<string | null> {
  if (!request.body) return null;
  const reader = request.body.getReader();
  const decoder = new TextDecoder();
  let total = 0;
  let text = '';
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_BODY_BYTES) {
      await reader.cancel();
      return null;
    }
    text += decoder.decode(value, { stream: true });
  }
  return text + decoder.decode();
}

export async function POST(request: Request) {
  if (/^(?:0|false|off|no)$/i.test(process.env.SATARK_LINK_SURVEY?.trim() || '')) {
    return error('Opening links is switched off on this deployment. The link text check still works.', 503, {}, 'disabled');
  }
  const contentType = request.headers.get('content-type')?.split(';', 1)[0].trim().toLowerCase();
  if (contentType !== 'application/json') return error('Content-Type must be application/json.', 415);
  const contentLength = request.headers.get('content-length');
  if (contentLength !== null && (!/^\d+$/.test(contentLength) || Number(contentLength) > MAX_BODY_BYTES)) {
    return error('Request body is too large.', 413);
  }

  let url: unknown;
  try {
    const text = await readBody(request);
    if (text === null) return error('Send a valid JSON request no larger than 8 KB.', 400);
    const body: unknown = JSON.parse(text);
    url = body && typeof body === 'object' && !Array.isArray(body) ? (body as Record<string, unknown>).url : undefined;
  } catch {
    return error('Send a valid JSON request.', 400);
  }
  if (typeof url !== 'string' || !url.trim()) return error('Enter a link to open.', 400);
  let target = url.trim();
  if (target.length > MAX_URL_CHARS) return error('Links longer than 2,048 characters are not opened.', 413);
  if (!/^https?:\/\//i.test(target)) {
    if (/^[a-z][a-z0-9+.-]*:/i.test(target) && !/^[a-z0-9.-]+:\d{1,5}(?:\/|$)/i.test(target)) {
      return error('Only http:// and https:// links are opened.', 400, {}, 'scheme');
    }
    target = 'https://' + target;
  }

  const rateLimit = await checkSurveyRateLimit(request);
  if (rateLimit.unavailable) return error('Link-opening protection could not be verified. Retry shortly.', 503, { 'Retry-After': '10' });
  if (rateLimit.limited) return error('Too many links opened. Wait a minute and retry.', 429, { 'Retry-After': '60' });
  if (inFlight >= MAX_IN_FLIGHT) return error('SATARK is busy opening other links. Retry in a few seconds.', 503, { 'Retry-After': '5' });

  inFlight += 1;
  try {
    const ownHost = request.headers.get('host')?.split(':')[0] || '';
    const fetched = await surveyFetch(target, { ownHosts: ownHost ? [ownHost] : [] });
    if (!fetched.ok && fetched.refused) return error(fetched.error, 422, {}, fetched.code);
    const report = await buildSurveyReport(target, fetched, {
      scanFile: (buffer: ArrayBuffer, name: string) => scanBuffer(buffer, name, { scoreHost }),
    });
    // Only the analysis leaves the server: never the fetched body or response headers.
    return NextResponse.json(report, { headers: { 'Cache-Control': 'no-store' } });
  } catch {
    return error('The link could not be surveyed. Try again later.', 502);
  } finally {
    inFlight -= 1;
  }
}
