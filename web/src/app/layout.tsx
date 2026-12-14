import type { Metadata, Viewport } from 'next';
import '@fontsource/press-start-2p/400.css';
import '@fontsource/vt323/400.css';
import '@fontsource/pixelify-sans/400.css';
import '@fontsource/pixelify-sans/500.css';
import '@fontsource/pixelify-sans/700.css';
import './theme.css';
import ArcadeAtmosphere from '../components/arcade-atmosphere';
import ArcadeParallax from '../components/arcade-parallax';
import { ArcadeCabinetBack, ArcadeCabinetFront } from '../components/arcade-cabinet';
import MotionBridge from '../components/motion-bridge';
import SiteFooter from './site-footer';

export const metadata: Metadata = {
  title: 'SATARK — Digital Security Workspace',
  description: 'Investigate suspicious digital content with evidence-backed security checks.',
};

export const viewport: Viewport = { themeColor: '#090714', colorScheme: 'dark' };

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body><ArcadeCabinetBack /><ArcadeAtmosphere /><ArcadeParallax />{children}<SiteFooter /><MotionBridge /><ArcadeCabinetFront /></body>
    </html>
  );
}
