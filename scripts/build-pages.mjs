// Prepare a folder Cloudflare Pages (or any static host) can serve as-is.
// It copies the already built single page to site/index.html unchanged and
// adds a _headers file. Nothing here adds a network request: the page keeps
// its own Content Security Policy (connect-src 'none' etc.).
import { copyFileSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';

rmSync('site', { recursive: true, force: true });
mkdirSync('site', { recursive: true });
copyFileSync('dist/forensicchef.html', 'site/index.html');

// Extra response headers. The second Content-Security-Policy is enforced in
// addition to the page's own <meta> policy, and only adds what a <meta>
// policy cannot: no framing by other sites.
writeFileSync(
  'site/_headers',
  [
    '/*',
    "  Content-Security-Policy: frame-ancestors 'none'",
    '  X-Frame-Options: DENY',
    '  X-Content-Type-Options: nosniff',
    '  Referrer-Policy: no-referrer',
    '  Permissions-Policy: camera=(), microphone=(), geolocation=(), usb=(), serial=(), bluetooth=()',
    '  Cross-Origin-Opener-Policy: same-origin',
    '',
  ].join('\n'),
);
console.log('site/index.html  site/_headers');
