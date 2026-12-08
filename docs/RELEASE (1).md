# Release checklist

## Synthetic demo
1. Inspect sample.txt and copy.txt together: one duplicate.
2. Inspect wrong-extension.bin: PDF detected, extension mismatch, corrected copy.
3. Recover pdf-with-extra-bytes.pdf: boundary candidate, 10 bytes removed. Open the output independently; this is not general PDF repair.
4. Verify older.zip with trusted-manifest.json: three matching entries.
5. Compare older.zip and newer.zip: one each added, missing, modified and unchanged.
6. Encrypt sample.txt and copy.txt using a test-only password of at least 12 characters. Restore the RST file; verify content and reject a wrong password.
7. Test cancellation, downloads, mobile layout and browser console. Record actual outcomes.

## Publish
Run npm test. Save output to docs/test-results.txt. Review git status and diff. For GitHub Pages, push the repository to GitHub, then choose Settings > Pages > Deploy from a branch > main (or actual default branch) > / (root). Verify the resulting HTTPS site and repeat demo checks. No deployment is claimed here.

## Scope
This is a reduced-scope academic release candidate. Full PDF structural repair/page recovery remains an unmet core blueprint requirement; metadata inspection/sanitization is deferred. Do not describe these as implemented. Record AI assistance and your own verification in the contribution log according to course rules.
