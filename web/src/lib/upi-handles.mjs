// Data only: UPI handles (the part after "@" in a UPI ID). No logic lives here.
//
// KNOWN_UPI_HANDLES is copied from NPCI's public lists of UPI apps:
//   UPI 3rd Party Apps (TPAP, handle per PSP bank):
//     https://www.npci.org.in/what-we-do/upi/3rd-party-apps
//   UPI PPI Apps (wallet issuers):
//     https://www.npci.org.in/what-we-do/upi/ppi-apps
// Both were read from the Internet Archive captures of December 2024
// (web.archive.org/web/20241225090407 and /20241220034130) because NPCI's
// redesigned site no longer serves them at those addresses. Bank apps also issue
// handles that these pages do not list, so a handle missing from here is only a
// reason to check, never proof of fraud.
export const KNOWN_UPI_HANDLES = Object.freeze([
  // 3rd party apps
  'abcdicici', // Aditya Birla Capital Digital
  'apl', 'yapl', 'rapl', // Amazon Pay
  'abfspay', // Bajaj Finserv, Bajaj Markets
  'bpunity', // BharatPe
  'axisb', 'yescred', // CRED
  'yescurie', // Curie Money
  'yesfam', // FamApp by Trio
  'fifederal', // Fi Money
  'fkaxis', // Flipkart UPI
  'freoicici', // Freo
  'gwaxis', // Genwise
  'okaxis', 'okhdfcbank', 'okicici', 'oksbi', // Google Pay
  'yesg', // Groww
  'inhdfc', // IND Money
  'jupiteraxis', // Jupiter Money
  'goaxb', // Kiwi
  'kphdfc', // Kredit.Pe
  'icici', // MakeMyTrip, WhatsApp
  'ikwik', // MobiKwik
  'mvhdfc', // Money View
  'naviaxis', // Navi
  'niyoicici', // Niyo Global
  'oneyes', // One Card
  'axb', // OkCredit
  'paytm', 'ptyes', 'ptaxis', 'pthdfc', 'ptsbi', // Paytm
  'ybl', 'ibl', 'axl', // PhonePe
  'yespop', // POPclub
  'rmrbl', // Rio Money
  'pingpay', // Samsung Pay
  'seyes', // salaryse
  'shriramhdfcbank', // Shriram One
  'sliceaxis', // slice
  'superyes', // super.money
  'tapicici', // Tata Neu
  'timecosmos', // TimePay
  'axisbank', // T Wallet
  'yestp', // Twid Pay
  'idfcbank', // Ultracash
  'waicici', 'waaxis', 'wahdfcbank', 'wasbi', // WhatsApp
  // PPI (wallet) apps
  'pockets', 'idfcpay', 'amazonpay', 'spicepay', 'omni', 'dhani', 'bpaywallet', 'trans', 'fam', 'pinelabs',
  'mbk', 'digikhata', 'oxymoney', 'slice', 'liv', 'paymoni', 'nye', 'payu', 'ebixcash', 'tbl', 'paulpay', 'obopay',
]);

// Handles a brand's own UPI IDs use. A payee name that claims one of these
// brands on any other handle is a warning sign. Brands from link-identity.mjs
// that are missing here (government bodies, Netflix, Microsoft ...) have no UPI
// handle of their own, so a payee name claiming them is always flagged.
// App handles come from the NPCI lists above; bank handles are each bank's own.
export const BRAND_UPI_HANDLES = Object.freeze({
  sbi: ['sbi'],
  hdfc: ['hdfcbank'],
  hdfcbank: ['hdfcbank'],
  icici: ['icici'],
  icicibank: ['icici'],
  axisbank: ['axisbank'],
  kotak: ['kotak'],
  pnb: ['pnb'],
  paytm: ['paytm', 'ptyes', 'ptaxis', 'pthdfc', 'ptsbi'],
  phonepe: ['ybl', 'ibl', 'axl'],
  amazon: ['apl', 'yapl', 'rapl', 'amazonpay'],
  amazonpay: ['apl', 'yapl', 'rapl', 'amazonpay'],
  flipkart: ['fkaxis'],
  whatsapp: ['waicici', 'waaxis', 'wahdfcbank', 'wasbi'],
});

// Public bodies scammers name in "pay a fine / fee / refund" QR codes, matched as
// words in the payee name on top of the brand list in link-identity.mjs.
export const GOVERNMENT_NAMES = Object.freeze([
  'rbi', 'reserve bank', 'police', 'cyber cell', 'cybercrime', 'cbi', 'enforcement directorate', 'customs',
  'trai', 'income tax', 'gst', 'court', 'government', 'govt', 'ministry', 'electricity board', 'municipal',
]);

// Words in a payee name or note that pitch scanning as a way to GET money.
export const RECEIVE_LURE_WORDS = Object.freeze([
  'refund', 'cashback', 'cash back', 'reward', 'prize', 'lottery', 'winner', 'won', 'receive', 'claim',
  'kyc', 'bonus', 'gift', 'lucky', 'payout',
]);
