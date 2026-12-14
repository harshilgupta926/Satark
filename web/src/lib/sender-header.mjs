// Read the "From" of an Indian SMS: a commercial header such as AD-HDFCBK-S, or a phone number.
// No Node imports: used by the message check on the server and safe to bundle.
//
// Header format, from TRAI:
// - "XY-ABCDEF": X is the access provider, Y the licence service area, ABCDEF the sender's
//   header (six characters today; regulations allow up to 11). TRAI, "Headers assigned by the
//   Access Providers to Principal Entities", https://www.trai.gov.in/sites/default/files/2024-09/Detail_Header_Prefixes_16062020.pdf
// - Suffix: the Telecom Commercial Communications Customer Preference (Second Amendment)
//   Regulations, 2025 (12 February 2025), Schedule-I item 2 as amended, requires access
//   providers to suffix "-P", "-S", "-T" and "-G" for Promotional, Service, Transactional and
//   Government messages. https://www.trai.gov.in/sites/default/files/2025-02/Regulation_12022025.pdf
// Known sender IDs come from TRAI's list of headers and the entities they are assigned to
// (June 2020): https://trai.gov.in/sites/default/files/2024-09/List_SMS_Headers_16062020.pdf
// See ml/build_lookalike_tables.py. The list is not complete, so a header that carries the
// brand's own short name (HDFC, SBI ...) also counts as the brand's.
import senderTable from './data/sms-sender-ids.json' with { type: 'json' };

const KNOWN = /** @type {Record<string, string[]>} */ (senderTable.senders);

export const SUFFIXES = {
  P: 'promotional',
  S: 'service',
  T: 'transactional',
  G: 'government',
};

// Brand: how a message names it, the short names its headers usually contain, and a display name.
const BRANDS = {
  sbi: { name: 'SBI', text: /\bsbi\b|\bstate bank of india\b|\byono\b/i, stems: ['SBI'] },
  hdfc: { name: 'HDFC Bank', text: /\bhdfc\b/i, stems: ['HDFC'] },
  icici: { name: 'ICICI Bank', text: /\bicici\b/i, stems: ['ICICI', 'ICIC', 'ICI'] },
  axis: { name: 'Axis Bank', text: /\baxis bank\b/i, stems: ['AXIS', 'AXS'] },
  kotak: { name: 'Kotak', text: /\bkotak\b/i, stems: ['KOTAK', 'KTK'] },
  pnb: { name: 'PNB', text: /\bpnb\b|\bpunjab national bank\b/i, stems: ['PNB'] },
  bob: { name: 'Bank of Baroda', text: /\bbank of baroda\b|\bbob (?:card|bank|world)\b/i, stems: ['BOB', 'BARODA'] },
  canara: { name: 'Canara Bank', text: /\bcanara bank\b/i, stems: ['CAN', 'CANARA'] },
  union: { name: 'Union Bank of India', text: /\bunion bank\b/i, stems: ['UNION', 'UBI'] },
  idfc: { name: 'IDFC FIRST Bank', text: /\bidfc\b/i, stems: ['IDFC'] },
  indusind: { name: 'IndusInd Bank', text: /\bindusind\b/i, stems: ['INDUS'] },
  yes: { name: 'YES Bank', text: /\byes bank\b/i, stems: ['YES'] },
  ippb: { name: 'India Post Payments Bank', text: /\bippb\b|\bindia post payments? bank\b/i, stems: ['IPB', 'IPPB'] },
  paytm: { name: 'Paytm', text: /\bpaytm\b/i, stems: ['PAYTM', 'PYTM'] },
  phonepe: { name: 'PhonePe', text: /\bphone ?pe\b/i, stems: ['PHONEP', 'PHONPE', 'PHNPE'] },
  amazon: { name: 'Amazon', text: /\bamazon\b/i, stems: ['AMAZON', 'AMAZN', 'AMZ'] },
  flipkart: { name: 'Flipkart', text: /\bflipkart\b/i, stems: ['FLIPK', 'FLPK', 'FKRT'] },
  irctc: { name: 'IRCTC', text: /\birctc\b/i, stems: ['IRCTC'] },
  npci: { name: 'NPCI', text: /\bnpci\b/i, stems: ['NPCI'] },
  incometax: { name: 'Income Tax Department', text: /\bincome ?tax (?:department|dept)\b/i, stems: ['ITD', 'INCOME'] },
};

// Wording of an account alert or an action on an account, where who sent it matters most.
// Brand offers ("10% off with XYZ Bank cards") do not match.
const ACCOUNT_WORDS = /\b(?:a\/c|acct|account|kyc|upi|otp|one[- ]time (?:password|code)|cvv|net ?banking|pan card|aadhaa?r|debited|credited|refund|blocked|suspended|verify|re-?activate)\b|(?:खाता|केवाईसी|ओटीपी)/i;

/**
 * Parse an SMS sender as shown on the phone.
 * kind: 'header' (with prefix, id, suffix, suffixMeaning), 'mobile' (an Indian 10-digit mobile number),
 * 'international' (a +country number outside India), 'number' (any other number), 'unknown', or null when empty.
 */
export function parseSender(raw) {
  const value = String(raw ?? '').trim().slice(0, 40);
  if (!value) return null;
  const compact = value.replace(/[\s().]/g, '');
  if (/^\+?[\d-]{5,}$/.test(compact)) {
    const digits = compact.replace(/-/g, '');
    if (digits.startsWith('+') && !digits.startsWith('+91')) return { kind: 'international', value: digits };
    const national = digits.replace(/^\+?91(?=\d{10}$)/, '').replace(/^0(?=\d{10}$)/, '');
    if (/^[6-9]\d{9}$/.test(national)) return { kind: 'mobile', value: national };
    return { kind: 'number', value: digits };
  }
  const header = value.toUpperCase().match(/^(?:([A-Z]{2})-)?([A-Z0-9]{3,11})(?:-([A-Z]))?$/);
  if (header) {
    const suffix = header[3] && SUFFIXES[header[3]] ? header[3] : null;
    return {
      kind: 'header', value: value.toUpperCase(), prefix: header[1] || null, id: header[2], suffix,
      suffixMeaning: suffix ? SUFFIXES[suffix] : null, unknownSuffix: header[3] && !suffix ? header[3] : null,
    };
  }
  return { kind: 'unknown', value };
}

/** Brands a message names, in the order of the brand table. */
export function brandsNamed(text) {
  return Object.keys(BRANDS).filter(brand => BRANDS[brand].text.test(String(text)));
}

/** The brand a sender ID belongs to, or null: from TRAI's list first, then from a brand's short name in the ID. */
export function senderBrand(id) {
  const upper = String(id).toUpperCase();
  for (const [brand, ids] of Object.entries(KNOWN)) if (ids.includes(upper)) return brand;
  return null;
}

function belongsTo(id, brand) {
  const upper = String(id).toUpperCase();
  return (KNOWN[brand] || []).includes(upper) || BRANDS[brand].stems.some(stem => upper.includes(stem));
}

/** Warning signs about who sent an SMS. Returns [] when no sender is given. */
export function senderSignals(rawSender, text) {
  const sender = parseSender(rawSender);
  if (!sender) return [];
  const message = String(text ?? '');
  const named = brandsNamed(message);
  const accountWords = ACCOUNT_WORDS.test(message);
  const sensitive = named.length > 0 || accountWords;
  const evidence = sender.value.slice(0, 40);
  const signals = [];
  const brandWords = named.map(brand => BRANDS[brand].name).join(', ');

  if ((sender.kind === 'mobile' || sender.kind === 'international') && sensitive) {
    signals.push({
      category: 'sender', severity: 'high', evidence,
      label: sender.kind === 'mobile' ? 'Bank or payment message from a personal mobile number' : 'Bank or payment message from a foreign number',
      explanation: 'Banks, payment apps and government offices in India send SMS from registered headers such as AD-HDFCBK-S, not from '
        + (sender.kind === 'mobile' ? 'a 10-digit mobile number.' : 'an international number.'),
    });
  }
  if (sender.kind === 'header' && sender.suffix === 'P' && accountWords) {
    signals.push({
      category: 'sender', severity: 'medium', evidence,
      label: 'Account or payment message from a promotional sender',
      explanation: 'The -P ending marks an advertising message. Real account alerts and OTPs come from -S (service) or -T (transactional) senders.',
    });
  }
  if (sender.kind === 'header' && accountWords && named.length > 0 && !named.some(brand => belongsTo(sender.id, brand))) {
    const owner = senderBrand(sender.id);
    signals.push({
      category: 'sender', severity: 'medium', evidence,
      label: 'Sender ID does not match the brand in the message',
      explanation: `The message names ${brandWords}, but the sender ID ${sender.id} is not one of its known IDs`
        + (owner ? ` (TRAI lists it for ${BRANDS[owner].name}).` : '.') + ' Check the alert in the official app.',
    });
  }
  return signals;
}
