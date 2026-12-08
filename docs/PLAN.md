# Implementation and evaluation plan
## Scope
Track D secure file handling is primary; Track A backup and recovery is secondary. Build browser-local tools first, validate with synthetic data, then deploy statically. Future advanced PDF repair requires a maintained parser and isolated processing; do not expose an unsafe backend.
## Architecture
Static HTML/CSS -> app.mjs UI -> engine.mjs binary processing -> explicit local downloads. No persistent database. Browser Web Crypto handles encryption. ZIP central directory and CRC32 checks establish entry readability, not authenticity. SHA-256 manifests establish comparison against a trusted reference.
## Threats and controls
Untrusted filenames: reject unsafe archive paths and render text via textContent. Resource abuse: bound input, entries and expansion; remaining risk is main-thread stalls. Confidentiality: no uploads, no external scripts, CSP; compromised hosting/browser remains a risk. Tampering: authenticated encryption, trusted manifest comparison. Password loss: no recovery mechanism. ZIP and PDF output may still contain unsafe content; do not open unknown documents without precautions. No claim of malware detection.
## Acceptance and remaining work
1. Run browser smoke tests for every tool and collect screenshots. Test Chromium and Firefox. Verify download contents independently.
2. Generate known synthetic originals and damaged copies; record actual recovery rate, elapsed time, hash equality and failures. Compare with a normal archive utility. Never invent results.
3. Extend tests for deflate, malformed headers, duplicate entries, expansion limits and manifest mismatch. Review path normalization and ZIP interoperability. Move heavy processing into a worker with cancellation and enforce runtime limits before broad public release.
4. Implement true PDF structural repair only after feasibility and security review. Optional metadata inspection and TAR support are not implemented.
5. Deploy static website, check HTTPS and CSP, verify browser network panel shows no file uploads. Record link and evidence.
6. Write report and slides in teacher's required structure: 3000-4500 words, 10-12 slides, 150-200 word abstract, reflection and contribution statement. Teacher limits AI-generated content to 20% unless LMS says otherwise; this generated scaffold is AI assistance, not evidence of student implementation. Obtain clarification on code use and make substantial personal contributions before submission.
## Evidence log template
Date | environment | fixture | expected | actual | elapsed | evidence path | student contribution | AI assistance
## Decisions
Static browser app instead of Next.js/FastAPI to remove hosting and upload risks. PDF boundary extraction only, not full repair. No external dependencies or account system. No public deployment or browser QA has been performed in this environment.
