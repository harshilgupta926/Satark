import SiteHeader from '../site-header';

const capabilities = [
  { id: 'text', title: 'Message & link check', status: 'Available · no account needed', detail: 'Paste a suspicious message or link and see each warning sign that was found, with a plain explanation. If you run your own AI model server, SATARK can use it for a second opinion; nothing is sent to a third-party AI service.', href: '/investigate', action: 'Check a message' },
  { id: 'url', title: 'Link inspector', status: 'Available · the link is never opened', detail: 'Take a link apart into its host, path and parameters and spot common tricks such as lookalike domains. Because the page is never visited, its content and reputation are not checked.', href: '/url', action: 'Inspect a link' },
  { id: 'image', title: 'Image check', status: 'Available · in your browser', detail: 'Read an image’s metadata and take its fingerprint. This is not a deepfake verdict or a scan for hidden threats.', href: '/image-review', action: 'Check an image' },
  { id: 'qr', title: 'QR code decoder', status: 'Available · in your browser', detail: 'Read a QR code from a photo or your camera and see exactly what it contains. If it holds a web link, you can check that link too; SATARK never opens it.', href: '/qr', action: 'Decode a QR code' },
  { id: 'pdf', title: 'Document review', status: 'Available · in your browser', detail: 'Pull the text out of PDFs (up to 50 pages or 15 MB) and text files (up to 2 MB), then flag pressure, payment and credential requests. Optional English OCR covers up to 10 low-text pages per run for scanned documents. Password-protected PDFs and Office files are not supported.', href: '/pdf-review', action: 'Review a document' },
  { id: 'video', title: 'Video frames', status: 'Available · in your browser', detail: 'Check an MP4 or WebM clip (up to 50 MB and 2 minutes) and pull up to six frames to look at closely. This tool does not analyze audio, cannot catch every edit and does not judge whether a video is genuine.', href: '/media-review', action: 'Open video frames' },
  { id: 'intel', title: 'Reputation lookups', status: 'Not included · by design', detail: 'SATARK never sends your links or files to outside reputation services. Its checks look at structure and patterns learned from public data, so no warning never means safe.', href: '/investigate', action: 'Check a message' },
  { id: 'firstlight', title: 'FIRSTLIGHT incident investigation', status: 'Available · in your browser or on your server', detail: 'Bring in logs or evidence files, confirm nothing was altered, and get findings, a timeline, open questions and a sealed report. Related alerts are grouped so a burst on one machine reads as one lead. Response actions on your machines are off until an administrator turns them on.', href: '/firstlight', action: 'Open FIRSTLIGHT' },
  { id: 'cases', title: 'Cases', status: 'Available · on this device or your server', detail: 'Create cases, add notes and evidence, track status and severity, and back up or restore everything. With a SATARK server, your team shares cases and each workspace sees only its own.', href: '/cases', action: 'Open cases' },
  { id: 'reports', title: 'Reports', status: 'Available · PDF, TXT and JSON', detail: 'Create a readable PDF or export notes and findings as TXT or JSON. Saved reports carry a fingerprint that is checked every time they are opened. They are review records, not certified forensic reports.', href: '/reports', action: 'Open reports' },
  { id: 'learn', title: 'Security training', status: 'Available · for learning', detail: 'Short Academy lessons, a 100-level Scam Challenge and a Classroom mode for groups that records scores only. Every scenario is practice material, not a real incident.', href: '/learn', action: 'Start learning' },
];

export default function ToolsPage() {
  return (
    <main className="shell">
      <SiteHeader />
      <div className="container subpage" id="main-content" tabIndex={-1}>
        <div className="eyebrow">All tools</div>
        <h1>Every tool, and what it can tell you.</h1>
        <p className="lead">Each entry says what the tool does, where it runs and what it cannot tell you, so you know how far to trust a result.</p>
        <div className="workspace-grid capability-grid">
          {capabilities.map((item) => (
            <article className="workspace-card" id={item.id} key={item.id}>
              <h2>{item.title}</h2>
              <p className="status-line"><strong>{item.status}</strong></p>
              <p>{item.detail}</p>
              <a className="btn btn-secondary" href={item.href}>{item.action} <span aria-hidden="true">↗</span></a>
            </article>
          ))}
        </div>
      </div>
    </main>
  );
}
