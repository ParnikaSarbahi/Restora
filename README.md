# RESTORA
Inspect. Recover. Protect.

Browser-local file inspection, supported archive recovery, backup assurance, comparison and encrypted backup restoration. No processing backend or account is required.

## Run
Use Node.js 22 or newer for tests. From the repository root:

```sh
npm test
python -m http.server 8000
```
Open http://localhost:8000 in a modern browser. Production requires HTTPS.

## Capabilities
- Inspector: signature identification, SHA-256, duplicate content, extension/MIME comparison, preliminary PDF/image/ZIP diagnostics, heuristic Office package recognition, header preview and unchanged-byte corrected-extension copies.
- Recovery: verified stored/DEFLATE ZIP entries when the central directory is readable; PDF boundary extraction only.
- Assurance: CRC32 and SHA-256 checks, manifest generation and comparison against a trusted baseline.
- Comparison: older/newer ZIP differences and earlier-version export.
- Secure backup: RST1, AES-256-GCM, PBKDF2-SHA256 (600,000 iterations), random salt and IV, embedded integrity manifest.

## Limits and privacy
Standard input limit 10 MiB; comparison permits two 10 MiB archives; encrypted restoration allows 48 extra bytes. ZIP expanded-size limit 50 MiB and entry limit 500. Generated archives must fit the 10 MiB limit including overhead. Processing timeout 30 seconds. Files remain local under the current application design. Reports can contain names, hashes and header bytes; encryption reports are not encrypted. Integrity checks do not establish malware safety. PDF page recovery, cross-reference reconstruction, damaged central-directory recovery and metadata sanitization are not implemented. This academic prototype has not received an independent security audit.

## Demo and deployment
See docs/RELEASE.md. Test results must be recorded from the actual repository, not assumed. Deploy static files only, using HTTPS. Do not publish private files or secrets.
