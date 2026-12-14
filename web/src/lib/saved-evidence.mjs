/**
 * A saved case holds two kinds of evidence rows: normalized event records saved
 * by FIRSTLIGHT (they carry metadata.local_evidence_id and the browser digest)
 * and original files uploaded as-is. Only event records belong in the
 * FIRSTLIGHT ledger; original files are verified against their server SHA-256.
 */
export function isEventRecord(row) {
  return Boolean(row && typeof row === 'object' && row.metadata && typeof row.metadata === 'object' &&
    typeof row.metadata.local_evidence_id === 'string');
}

export function isOriginalFile(row) {
  return Boolean(row && typeof row === 'object' && !isEventRecord(row) &&
    typeof row.id === 'string' && typeof row.source_sha256 === 'string' &&
    typeof row.original_filename === 'string' && typeof row.size_bytes === 'number' &&
    typeof row.content_type === 'string');
}
