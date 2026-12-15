/**
 * Outlook .msg reader for Investigate. Loaded only when a .msg file is chosen.
 *
 * The .msg is converted to the same structure parseEmlWithHashes returns: its transport
 * headers (or headers rebuilt from MAPI properties) plus a plain-text body go through the
 * .eml parser. Attachments are listed and hashed; they are never opened, run or rendered.
 */
import MsgReaderModule from '@kenjiuno/msgreader';
import { isRiskyAttachmentName, parseEml, riskyAttachmentCue, sha256Hex } from './eml-parser.mjs';

// The package is CommonJS with a default export; Node and bundlers expose it differently.
const MsgReader = MsgReaderModule.default || MsgReaderModule;

export const MAX_MSG_BYTES = 10 * 1024 * 1024;
const MAX_ATTACHMENTS = 20;
const MAX_BODY_CHARS = 400 * 1024;
const CFB_MAGIC = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
// Body framing comes from the rebuilt message, not the original MIME structure.
const DROP_HEADERS = /^(?:content-type|content-transfer-encoding|mime-version|content-disposition):/i;

function oneLine(value) {
  return String(value || '').replace(/[\r\n]+/g, ' ').trim().slice(0, 998);
}

function headerBlockFrom(fields) {
  const transport = String(fields.headers || '').replace(/\r?\n[ \t]+/g, ' ').trim();
  if (transport) {
    return transport.split(/\r?\n/).filter(line => line.trim() && !DROP_HEADERS.test(line)).join('\r\n');
  }
  const lines = [];
  const email = oneLine(fields.senderSmtpAddress || fields.senderEmail);
  const name = oneLine(fields.senderName).replace(/"/g, '');
  if (email || name) lines.push(`From: ${name ? `"${name}" ` : ''}${email.includes('@') ? `<${email}>` : ''}`.trim());
  if (fields.subject) lines.push(`Subject: ${oneLine(fields.subject)}`);
  const date = fields.clientSubmitTime || fields.messageDeliveryTime || '';
  if (date) lines.push(`Date: ${oneLine(date)}`);
  if (fields.messageId) lines.push(`Message-ID: ${oneLine(fields.messageId)}`);
  return lines.join('\r\n');
}

function looksLikeCfb(bytes) {
  return bytes.length >= 512 && CFB_MAGIC.every((b, i) => bytes[i] === b);
}

/** Parse an Outlook .msg (ArrayBuffer) into the parseEmlWithHashes structure. */
export async function parseMsgWithHashes(buffer) {
  if (!(buffer instanceof ArrayBuffer) || buffer.byteLength === 0) return { ok: false, error: 'The .msg file is empty.' };
  if (buffer.byteLength > MAX_MSG_BYTES) return { ok: false, error: 'Outlook .msg files must be 10 MB or smaller.' };
  if (!looksLikeCfb(new Uint8Array(buffer, 0, Math.min(buffer.byteLength, 512)))) {
    return { ok: false, error: 'This is not an Outlook .msg file.' };
  }

  let reader;
  let fields;
  try {
    reader = new MsgReader(buffer);
    fields = reader.getFileData();
  } catch {
    return { ok: false, error: 'Could not read the .msg file.' };
  }
  if (!fields || fields.error) return { ok: false, error: 'Could not read the .msg file.' };

  // A damaged or foreign compound file can parse as an empty message; do not report that as mail.
  const hasContent = ['headers', 'subject', 'body', 'bodyHtml', 'senderEmail', 'senderSmtpAddress', 'senderName'].some(k => fields[k]) || (fields.attachments || []).length > 0;
  if (!hasContent) return { ok: false, error: 'Could not read the .msg file.' };

  const html = typeof fields.bodyHtml === 'string' ? fields.bodyHtml : '';
  const body = String(fields.body || '').slice(0, MAX_BODY_CHARS);
  const contentType = body || !html ? 'text/plain; charset=utf-8' : 'text/html; charset=utf-8';
  const headerBlock = headerBlockFrom(fields);
  const eml = `${headerBlock}\r\nMIME-Version: 1.0\r\nContent-Type: ${contentType}\r\n\r\n${body || html.slice(0, MAX_BODY_CHARS)}`;
  const parsed = parseEml(eml);
  if (!parsed.ok) return parsed;

  const attachments = [];
  for (const [index, item] of (fields.attachments || []).slice(0, MAX_ATTACHMENTS).entries()) {
    const embedded = item.innerMsgContent === true;
    const rawName = embedded ? `${item.name || 'message'}.msg` : (item.fileName || item.fileNameShort || 'attachment.bin');
    const filename = String(rawName).replace(/[^\w.\- ]+/g, '_').slice(0, 160);
    const meta = {
      filename,
      contentType: String(item.attachMimeTag || (embedded ? 'application/vnd.ms-outlook' : 'application/octet-stream')).slice(0, 100),
      sizeBytes: Number(item.contentLength) || 0,
      riskyExtension: isRiskyAttachmentName(filename) || isRiskyAttachmentName(rawName),
    };
    if (!embedded && meta.sizeBytes <= MAX_MSG_BYTES) {
      try {
        const { content } = reader.getAttachment(index);
        meta.sizeBytes = content.byteLength;
        meta.sha256 = await sha256Hex(content);
      } catch {
        // Keep the name; a damaged attachment stream is listed without a hash.
      }
    }
    attachments.push(meta);
  }

  const { _attachmentBytes: _unused, ...clean } = parsed;
  const risky = attachments.filter(a => a.riskyExtension).map(a => a.filename);
  return {
    ...clean,
    sourceFormat: 'msg',
    attachments,
    cues: risky.length ? [...clean.cues, riskyAttachmentCue(risky)] : clean.cues,
  };
}
