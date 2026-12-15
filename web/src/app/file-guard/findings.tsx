// Plain-language presentation of File Guard / media-guard / pickle-guard findings.
// Display only: codes, severities and details come unchanged from the lib scanners.

export type Finding = { code: string; severity: string; detail: string; rule_id?: string };
export type FindingFamily = 'pickle' | 'svg' | 'media' | 'file';

const SEVERITY_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const SEVERITY_LABEL: Record<string, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Note' };

const TITLES: Record<string, string> = {
  MEDIA_DATA_AFTER_END: 'Hidden data after the picture or video ends',
  MEDIA_EXTRA_PICTURE_OR_CLIP: 'Extra picture or clip stored inside',
  MEDIA_DECOMPRESSION_BOMB: 'Oversized image that can freeze apps',
  MEDIA_MALFORMED_STRUCTURE: 'Damaged or unusual structure',
  MEDIA_EMBEDDED_ARCHIVE: 'Archive hidden inside',
  MEDIA_EMBEDDED_PROGRAM: 'Program hidden inside',
  MEDIA_EMBEDDED_CODE: 'Script or web code hidden inside',
  SVG_ACTIVE_CONTENT: 'SVG image contains runnable code',
  SVG_XML_ENTITIES: 'SVG defines XML entities',
  SVG_EXTERNAL_RESOURCES: 'SVG loads content from the internet',
  PICKLE_FILE: 'Python pickle or saved model',
  PICKLE_DANGEROUS_IMPORT: 'Runs dangerous code when loaded',
  PICKLE_UNKNOWN_IMPORT: 'Loads outside Python code',
  PICKLE_MALFORMED: 'Damaged pickle data',
  PICKLE_MULTIPLE_STREAMS: 'Several pickles back to back',
  PICKLE_NOT_INSPECTED: 'Part of the file could not be checked',
  PICKLE_TRAILING_DATA: 'Extra bytes after the pickle',
  DOUBLE_EXTENSION: 'Disguised file extension',
  BIDI_FILENAME: 'Hidden characters in the file name',
  EXECUTABLE_FILE: 'Program or script file',
  EXTENSION_SIGNATURE_MISMATCH: 'Name does not match the contents',
  BUILTIN_PATTERN_MATCH: 'Matches a known malicious pattern',
  BINARY_STRUCTURE_ANOMALY: 'Unusual program structure',
  HIGH_ENTROPY_EXECUTABLE: 'Packed or encrypted program',
  APK_HIGH_RISK_PERMISSIONS: 'Sensitive Android permissions',
  NATIVE_LIBRARIES: 'Ships native code libraries',
  EMBEDDED_RISKY_URL: 'Risky link inside',
  KNOWN_MALICIOUS_HASH: 'Known malware',
  UNKNOWN_SIGNATURE: 'Unrecognised file type',
};

export function familyOf(code: string): FindingFamily {
  if (code.startsWith('PICKLE_')) return 'pickle';
  if (code.startsWith('SVG_')) return 'svg';
  if (code.startsWith('MEDIA_')) return 'media';
  return 'file';
}

export function severityRank(severity: string) { return SEVERITY_RANK[severity] ?? 5; }
export function severityLabel(severity: string) { return SEVERITY_LABEL[severity] ?? severity; }
export function sortFindings<T extends Finding>(items: T[]) { return [...items].sort((a, b) => severityRank(a.severity) - severityRank(b.severity)); }

function titleOf(code: string) {
  return TITLES[code] ?? code.toLowerCase().replace(/_/g, ' ').replace(/^./, c => c.toUpperCase());
}

const MEANING: Record<string, string> = {
  MEDIA_DATA_AFTER_END: 'Bytes sit after the real end of the picture or video. Viewers ignore them, but other software can read them.',
  MEDIA_EXTRA_PICTURE_OR_CLIP: 'A second picture or clip is stored inside this one, out of sight.',
  MEDIA_DECOMPRESSION_BOMB: 'The file is tiny but claims a huge picture. Opening it can freeze or crash the app.',
  MEDIA_MALFORMED_STRUCTURE: 'The internal layout is broken. This is common when a file has been edited to smuggle data.',
  MEDIA_EMBEDDED_ARCHIVE: 'A zip, rar or similar archive is tucked inside. It is not part of the picture or video.',
  MEDIA_EMBEDDED_PROGRAM: 'A Windows, Linux or Android program is tucked inside this file.',
  MEDIA_EMBEDDED_CODE: 'Script or web code is hidden in the file. Some viewers and browsers can run it.',
  SVG_ACTIVE_CONTENT: 'SVG is a web format, so it can carry scripts. They can run when the image is opened in a browser.',
  SVG_XML_ENTITIES: 'The file defines XML entities, a trick used to read local files or overload the viewer.',
  SVG_EXTERNAL_RESOURCES: 'Opening it makes your device contact another server, which can reveal that you opened it.',
  PICKLE_FILE: 'Pickle is a Python format that can run code when loaded. Saved models often use it.',
  PICKLE_DANGEROUS_IMPORT: 'Loading this file would call functions that can run programs or change files on your computer.',
  PICKLE_UNKNOWN_IMPORT: 'It pulls in code that is not on the known-safe list. Check what it is before loading.',
  PICKLE_MALFORMED: 'The data does not parse cleanly, so it could not be fully checked.',
  PICKLE_MULTIPLE_STREAMS: 'More than one pickle is stored in the file. Extra ones can hide code.',
  PICKLE_NOT_INSPECTED: 'Some of the content could not be read, so it was not checked.',
  PICKLE_TRAILING_DATA: 'Bytes follow the pickle. A loader may ignore them while other software reads them.',
};

const CHECKED: { title: string; items: string }[] = [
  { title: 'Pictures and videos', items: 'Data after the end, hidden pictures or clips, oversized images, programs, archives and scripts inside.' },
  { title: 'SVG images', items: 'Embedded scripts, XML entities and links that load from the internet.' },
  { title: 'Python pickle and model files', items: 'Imports that can run code, unknown imports, damaged or stacked pickles.' },
  { title: 'Any file', items: 'Fake extensions, name tricks, real file type, programs, Android permissions and links inside.' },
];

/** Findings grouped under one heading per severity, most serious first. Each shows title, meaning, scanner detail and code. */
export function FindingList({ findings }: { findings: Finding[] }) {
  const sorted = sortFindings(findings);
  const levels = Array.from(new Set(sorted.map(f => f.severity)));
  return (
    <div className="finding-groups">
      {levels.map(level => {
        const group = sorted.filter(f => f.severity === level);
        return (
          <section key={level} className="finding-group" data-severity={level} aria-label={`${severityLabel(level)} findings`}>
            <h4 className="finding-group-title">{severityLabel(level)} <span>({group.length})</span></h4>
            <ul className="result-list finding-list">
              {group.map((s, i) => (
                <li key={`${s.code}-${i}`} data-severity={s.severity}>
                  <div className="finding-head">
                    <span className="sev-badge" data-severity={s.severity}>{severityLabel(s.severity)}</span>
                    <strong>{titleOf(s.code)}</strong>
                  </div>
                  <p>{s.detail}</p>
                  {MEANING[s.code] && <p className="finding-meaning"><b>What it means:</b> {MEANING[s.code]}</p>}
                  <small className="finding-code">{s.rule_id ?? s.code}</small>
                </li>
              ))}
            </ul>
          </section>
        );
      })}
    </div>
  );
}

/** Shown when nothing fired: says what was looked for so a clean result is not a blank. */
export function EmptyFindings() {
  return (
    <div className="finding-empty">
      <p><strong>Nothing suspicious found.</strong> These are the checks that ran:</p>
      <ul>{CHECKED.map(c => <li key={c.title}><b>{c.title}.</b> {c.items}</li>)}</ul>
    </div>
  );
}

/** One concrete next step per kind of problem found, most serious first. */
export function nextSteps(findings: Finding[], riskLevel: string): string[] {
  const serious = (f: Finding) => severityRank(f.severity) <= 1;
  const moderate = (f: Finding) => severityRank(f.severity) <= 2;
  const has = (family: FindingFamily, test: (f: Finding) => boolean = () => true) => findings.some(f => familyOf(f.code) === family && test(f));
  const steps: string[] = [];
  if (has('pickle', serious)) steps.push('Do not load it with pickle, joblib or torch.load. Ask the source for a safetensors or ONNX copy, which cannot run code.');
  else if (has('pickle')) steps.push('Load it only if you trust where it came from. Formats such as safetensors or ONNX are safer because they cannot run code.');
  if (has('svg', serious)) steps.push('Do not open this SVG in a web browser or email. If you need the picture, convert it to PNG first.');
  else if (has('svg', moderate)) steps.push('Opening it can reach out to the internet. Convert it to PNG before sharing or opening it.');
  if (has('media', serious)) steps.push('Do not extract, rename or forward it. If you need the picture or clip, take a screenshot or re-save it in an editor, which drops the hidden part.');
  else if (has('media', moderate)) steps.push('Open it only in a normal photo or video viewer, and confirm the source before passing it on.');
  if (has('file', serious) || riskLevel === 'critical') steps.push('Do not run or open it. Delete it unless you know exactly where it came from.');
  else if (has('file', moderate)) steps.push('Confirm with the sender, through a channel you trust, before opening it.');
  if (steps.length === 0) steps.push('Open it only if you expected it from someone you trust.');
  return steps;
}

/** One-sentence summary that matches what was actually found. */
export function riskSummary(findings: Finding[], riskLevel: string): string {
  const risky = riskLevel === 'high' || riskLevel === 'critical';
  const top = sortFindings(findings).filter(f => severityRank(f.severity) <= (risky ? 1 : 2)).map(f => familyOf(f.code));
  if (risky) {
    if (top[0] === 'pickle') return 'Opening this file in Python would run code on your computer. Do not open it.';
    if (top[0] === 'svg') return 'This image carries code that can run when it is opened in a browser. Do not open it there.';
    if (top[0] === 'media') return 'Something is hidden in this file that is not part of the picture or video. Do not open it outside a normal viewer.';
    return 'Several checks found signs of a disguised or harmful file. Do not open it unless you know exactly where it came from.';
  }
  if (riskLevel === 'medium') return 'One check looks off. Confirm the source before opening.';
  return 'None of the checks found a problem. That is not a guarantee of safety, only that nothing known was found.';
}
