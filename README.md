# Restora
Browser-first file integrity and backup assurance prototype. No server, account, analytics, or file upload. Primary academic track D, secondary A.

## Run
Install Python 3 and Node.js 22 or later (Node only for tests). From this directory run `python -m http.server 8000 --bind 127.0.0.1`, then open http://localhost:8000. Do not open index.html directly. Use a current Chromium or Firefox browser with Web Crypto and DecompressionStream support. Run `node --test tests/*.mjs` for engine tests.

## Deploy
Publish this directory as a static site on GitHub Pages (public repository, Settings > Pages > deploy from branch, main/root). HTTPS is required for Web Crypto outside localhost. No build step. Confirm the host's current free-plan terms and your assignment rules. Only publish synthetic fixtures. No deployment has been performed here. Do not add third-party scripts or analytics. Test the actual hosted site before sharing.

## Features
Signature recognition and SHA-256, duplicate detection, ZIP checksum validation and salvage of readable entries, manifest comparison, backup comparison, encrypted backup creation and restoration, PDF boundary candidate extraction. ZIP supports stored and raw-deflate entries with readable central directories; not ZIP64, split or encrypted archives. Output archives use stored entries. PDF extraction is not structural repair, and does not prove readability. No TAR, Office-specific parsing, privacy sanitization, disk recovery, or server-side processing. All results are derived from selected files.

## Security
Browser-only processing avoids server retention and cross-user job access. No network requests from the app (CSP connect-src none). Downloads are explicit; original files are not modified. Files are treated as data, never rendered as HTML or executed. Input cap 10 MiB (9 MiB for encryption), 500 entries, 50 MiB expanded data per archive. No formal sandbox beyond browser isolation, no independent security audit, no worker timeouts; malicious or large files may still freeze a tab. Do not use sensitive files for academic demos. Use independent backups. See docs/PLAN.md.

## RST1 format
4 ASCII bytes RST1, 16 random salt bytes, 12 random IV bytes, then AES-256-GCM ciphertext and 128-bit authentication tag. First 32 bytes authenticated as additional data. PBKDF2 SHA-256, 600000 iterations, UTF-8 password. Payload is a stored ZIP with RESTORA-MANIFEST.json. Losing the password means losing access. This is a prototype format, not an independently reviewed archival standard.
