// "This result is wrong" reports, kept in this browser only. They are the way to build a real,
// consented test set: nothing is sent anywhere, and the message text is stored only when the
// person ticks the box for it.
export const FEEDBACK_KEY = 'satark-result-feedback-v1';
export const FEEDBACK_LIMIT = 200;

export function buildFeedback({ verdict, score, signs, correctLabel, text, sender, includeText, now = new Date() }) {
  if (!['scam', 'genuine'].includes(correctLabel)) throw new Error('correctLabel must be scam or genuine');
  const entry = {
    version: 1,
    reported_at: now.toISOString(),
    satark_verdict: String(verdict),
    satark_score: Number(score),
    satark_signs: [...new Set(signs.map(String))],
    person_says: correctLabel,
    text_included: Boolean(includeText),
  };
  if (includeText) {
    entry.text = String(text).slice(0, 12000);
    if (sender) entry.sender = String(sender).slice(0, 40);
  }
  return entry;
}

export function readFeedback(storage) {
  try {
    const list = JSON.parse(storage.getItem(FEEDBACK_KEY) || '[]');
    return Array.isArray(list) ? list : [];
  } catch {
    return [];
  }
}

export function saveFeedback(storage, entry) {
  const list = [...readFeedback(storage), entry].slice(-FEEDBACK_LIMIT);
  storage.setItem(FEEDBACK_KEY, JSON.stringify(list));
  return list.length;
}

export function clearFeedback(storage) {
  storage.removeItem(FEEDBACK_KEY);
}

export function exportFeedback(list, now = new Date()) {
  return JSON.stringify({
    format: 'satark-result-feedback',
    version: 1,
    exported_at: now.toISOString(),
    note: 'Reports where a person said a SATARK result was wrong. Message text is present only where they chose to include it.',
    reports: list,
  }, null, 2) + '\n';
}
