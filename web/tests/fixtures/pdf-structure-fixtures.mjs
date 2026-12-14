// Hand-built test PDFs for the PDFiD-style structure check. Built in memory at test time.
// The "suspicious" files only carry structure: scripts are app.alert('test'), launch targets are
// file names that do not exist, and the embedded file is a few bytes of plain text. No real malware.
import { deflateSync } from 'node:zlib';

const enc = (text) => Buffer.from(text, 'latin1');

/**
 * Build a PDF from numbered objects (1..n). Each object is a string body or { dict, stream }.
 * The xref table carries correct offsets so pdf.js and pdfid read the files normally.
 */
export function buildPdf(objects, { trailer = '/Root 1 0 R', prefix = '', header = '%PDF-1.7\n%\xe2\xe3\xcf\xd3\n', xref = true } = {}) {
  const parts = [enc(prefix + header)];
  let offset = parts[0].length;
  const offsets = [];
  objects.forEach((object, index) => {
    offsets.push(offset);
    let chunk;
    if (typeof object === 'string') chunk = enc(`${index + 1} 0 obj\n${object}\nendobj\n`);
    else {
      const data = typeof object.stream === 'string' ? enc(object.stream) : Buffer.from(object.stream);
      chunk = Buffer.concat([enc(`${index + 1} 0 obj\n<< ${object.dict} /Length ${data.length} >>\nstream\n`), data, enc('\nendstream\nendobj\n')]);
    }
    parts.push(chunk);
    offset += chunk.length;
  });
  if (xref) {
    let table = `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
    for (const value of offsets) table += String(value).padStart(10, '0') + ' 00000 n \n';
    parts.push(enc(table + `trailer\n<< /Size ${objects.length + 1} ${trailer} >>\nstartxref\n${offset}\n%%EOF\n`));
  } else {
    parts.push(enc(`trailer\n<< ${trailer} >>\n%%EOF\n`));
  }
  return new Uint8Array(Buffer.concat(parts));
}

const flate = (text) => deflateSync(Buffer.from(text, 'latin1'));
const page = (parent, contents, extra = '') => `<< /Type /Page /Parent ${parent} 0 R /MediaBox [0 0 612 792] /Contents ${contents} 0 R /Resources << /Font << /F1 4 0 R >> >> ${extra}>>`;
const text = (line) => `BT /F1 18 Tf 72 720 Td (${line}) Tj ET`;
const font = '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>';

function objectStream(entries) {
  let header = '';
  let body = '';
  for (const [num, value] of entries) {
    header += `${num} ${body.length} `;
    body += value + '\n';
  }
  return { dict: `/Type /ObjStm /N ${entries.length} /First ${header.length} /Filter /FlateDecode`, stream: deflateSync(Buffer.from(header + body, 'latin1')) };
}

export function pdfStructureFixtures() {
  return {
    'benign-text.pdf': buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      page(2, 5),
      font,
      { dict: '', stream: text('Quarterly newsletter') },
    ]),
    'benign-multipage-flate.pdf': buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R 6 0 R 8 0 R] /Count 3 >>',
      page(2, 5),
      font,
      { dict: '/Filter /FlateDecode', stream: flate(text('Page one')) },
      page(2, 7),
      { dict: '/Filter /FlateDecode', stream: flate(text('Page two')) },
      page(2, 9),
      { dict: '/Filter /FlateDecode', stream: flate(text('Page three')) },
    ]),
    'benign-link.pdf': buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      page(2, 5, '/Annots [6 0 R] '),
      font,
      { dict: '', stream: text('Read the docs') },
      '<< /Type /Annot /Subtype /Link /Rect [72 700 300 730] /A << /S /URI /URI (https://example.org/docs) >> >>',
    ]),
    'benign-form.pdf': buildPdf([
      '<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [6 0 R] >> >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      page(2, 5, '/Annots [6 0 R] '),
      font,
      { dict: '', stream: text('Name:') },
      '<< /Type /Annot /Subtype /Widget /FT /Tx /T (name) /Rect [140 700 400 730] /P 3 0 R >>',
    ]),
    'openaction-js.pdf': buildPdf([
      '<< /Type /Catalog /Pages 2 0 R /OpenAction 6 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      page(2, 5),
      font,
      { dict: '', stream: text('Hello') },
      "<< /Type /Action /S /JavaScript /JS (app.alert\\('test'\\);) >>",
    ]),
    'js-stream-flate.pdf': buildPdf([
      '<< /Type /Catalog /Pages 2 0 R /Names << /JavaScript 6 0 R >> >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      page(2, 5, '/AA << /O 7 0 R >> '),
      font,
      { dict: '', stream: text('Hello') },
      '<< /Names [(start) 7 0 R] >>',
      '<< /S /JavaScript /JS 8 0 R >>',
      { dict: '/Filter /FlateDecode', stream: flate("app.alert('test');\n// <script>not markup</script>") },
    ]),
    'js-hex-obfuscated.pdf': buildPdf([
      '<< /Type /Catalog /Pages 2 0 R /OpenAct#69on 6 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      page(2, 5),
      font,
      { dict: '', stream: text('Hello') },
      // /J#53 is /JS and the script itself is a hex string: app.alert('test')
      '<< /S /J#61va#53cript /J#53 <6170702e616c6572742827746573742729> >>',
    ]),
    'launch-missing-file.pdf': buildPdf([
      '<< /Type /Catalog /Pages 2 0 R /OpenAction 6 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      page(2, 5),
      font,
      { dict: '', stream: text('Hello') },
      '<< /S /Launch /F (satark-test-missing-file.txt) /Win << /F (satark-test-missing-file.exe) /P (--test-only) >> /NewWindow true >>',
    ]),
    'embedded-file.pdf': buildPdf([
      '<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles << /Names [(note.txt) 6 0 R] >> >> >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      page(2, 5),
      font,
      { dict: '', stream: text('See attachment') },
      '<< /Type /Filespec /F (note.txt) /UF (note.txt) /EF << /F 7 0 R >> >>',
      { dict: '/Type /EmbeddedFile /Subtype /text#2Fplain', stream: 'hello test' },
    ]),
    'objstm-js-uri.pdf': buildPdf([
      '<< /Type /Catalog /Pages 2 0 R /OpenAction 7 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      page(2, 5, '/Annots [8 0 R] '),
      font,
      { dict: '', stream: text('Packed objects') },
      objectStream([
        [7, "<< /S /JavaScript /JS (app.alert\\('test'\\)) >>"],
        [8, '<< /Type /Annot /Subtype /Link /Rect [0 0 10 10] /A << /S /URI /URI (http://192.168.10.20/login) >> >>'],
      ]),
    ]),
    'uri-lookalike.pdf': buildPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      page(2, 5, '/Annots [6 0 R 7 0 R 8 0 R] '),
      font,
      { dict: '', stream: text('Verify your account') },
      '<< /Type /Annot /Subtype /Link /Rect [0 0 10 10] /A << /S /URI /URI (http://paypal.com.account-verify.example.top/login?next=https://example.org) >> >>',
      '<< /Type /Annot /Subtype /Link /Rect [0 0 10 10] /A << /S /URI /URI 9 0 R >> >>',
      '<< /Type /Annot /Subtype /Link /Rect [0 0 10 10] /A << /S /URI /URI (mailto:help@example.org) >> >>',
      '(https://example.org/indirect)',
    ]),
    'rare-keywords.pdf': buildPdf([
      '<< /Type /Catalog /Pages 2 0 R /AcroForm << /XFA 6 0 R /Fields [] >> >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      page(2, 5),
      font,
      { dict: '/Filter /JBIG2Decode /DecodeParms << /Colors 33554432 /Colors 16777216 >>', stream: 'xx' },
      { dict: '', stream: '<xdp:xdp/>' },
      '<< /Type /Annot /Subtype /RichMedia /RichMediaContent << >> >>',
    ], { trailer: '/Root 1 0 R /Encrypt << /Filter /Standard >>' }),
    'junk-before-header.pdf': buildPdf([
      '<< /Type /Catalog /Pages 2 0 R /OpenAction << /S /JavaScript /JS (app.alert\\(\'test\'\\)) >> >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      page(2, 5),
      font,
      { dict: '', stream: text('Offset header') },
    ], { prefix: 'JUNK-BEFORE-HEADER\r\n' }),
    'case-and-escapes.pdf': buildPdf([
      '<< /Type /Catalog /Pages 2 0 R /javascript 6 0 R /Page#73 2 0 R /JavaScriptX 1 /J#ZZ 1 /J# >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      page(2, 5),
      font,
      { dict: '', stream: text('Case test') },
      // UTF-16BE script with a right-to-left override that must come back escaped.
      '<< /S /JavaScript /JS <FEFF0061007000700020202E0074006500730074> >>',
    ]),
    'damaged-flate.pdf': buildPdf([
      '<< /Type /Catalog /Pages 2 0 R /OpenAction 6 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      page(2, 5),
      font,
      { dict: '', stream: text('Hello') },
      '<< /S /JavaScript /JS 7 0 R >>',
      { dict: '/Filter /FlateDecode', stream: Buffer.concat([deflateSync(Buffer.from("app.alert('test');")), Buffer.from('trailing junk')]) },
    ], { xref: false }),
  };
}
