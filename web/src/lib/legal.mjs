// Who runs this SATARK deployment, for the privacy and terms pages.
// Set these in the hosting environment before launch; they are public values.
export const OPERATOR_NAME = process.env.NEXT_PUBLIC_SATARK_OPERATOR_NAME || '';
export const CONTACT_EMAIL = process.env.NEXT_PUBLIC_SATARK_CONTACT_EMAIL || '';
export const LEGAL_UPDATED = '14 December 2026';

export function operatorLabel() {
  return OPERATOR_NAME || 'the organisation that runs this SATARK service';
}

export function contactLabel() {
  return CONTACT_EMAIL || 'the contact address published by the organisation that runs this SATARK service';
}
