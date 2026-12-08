# RESTORA

### Secure Online File Recovery, Integrity & Backup Assurance Platform

**Inspect. Recover. Protect.**

\
\
\
\


## Live Demo

[**Launch RESTORA**](https://parnikasarbahi.github.io/Restora/)

No installation, registration or file uploads required.

## Overview

RESTORA is a privacy-focused cybersecurity web application designed for file identification, supported file recovery, backup integrity verification, backup comparison and secure data protection.

Traditional online file recovery services often require users to upload potentially sensitive documents to external servers. RESTORA addresses this concern by performing its file-processing operations directly within the user's browser.

The platform combines binary file analysis, cryptographic hashing, controlled archive processing and authenticated encryption into a unified, accessible toolkit.

RESTORA was developed as a Problem-Based Learning project for **CSSF4017P — OS, Application & Cloud Security**.

## Features

### 1. Advanced File Inspector

- Binary signature-based file identification.

- SHA-256 fingerprint generation.

- Duplicate content detection.

- File extension mismatch detection.

- Declared MIME type comparison.

- Hexadecimal and ASCII header visualization.

- Preliminary structural diagnostics for PDF, PNG and JPEG files.

- ZIP archive integrity inspection.

- Heuristic identification of DOCX, XLSX and PPTX packages.

- Diagnostic recommendations.

- Corrected-extension file downloads.

- Downloadable JSON inspection reports.

Corrected-extension copies preserve the original binary contents. Renaming does not repair or sanitize a file.

### 2. File Recovery

**ZIP Recovery**

- Inspects supported ZIP archive structures.

- Verifies individual entries using CRC32 and size checks.

- Identifies readable and failed entries.

- Exports verified files individually or through a reconstructed ZIP archive.

- Preserves original input files.

**PDF Recovery**

- Identifies recognizable PDF boundaries.

- Extracts candidates using PDF header and end-of-file markers.

- Removes surrounding unwanted bytes in supported scenarios.

- Reports the number of bytes removed.

- Generates a downloadable PDF candidate.

PDF recovery currently performs boundary extraction rather than complete structural reconstruction.

### 3. Backup Assurance

- ZIP archive integrity verification.

- SHA-256 manifest generation.

- Comparison against independently trusted manifests.

- Detection of missing, modified, corrupted and unexpected files.

- Downloadable verification reports.

- Export of verified archive contents.

Archive readability alone does not establish backup completeness. A trusted reference manifest is required to evaluate whether the expected files are present and unchanged.

### 4. Backup Comparison

Compares older and newer ZIP backups using relative file paths and SHA-256 fingerprints.

| Classification | Description |
| - | - |
| Added | File exists only in the newer backup |
| Missing | File exists only in the older backup |
| Modified | File path matches, but contents differ |
| Unchanged | File path and content fingerprint match |

Additional functionality includes duplicate content grouping and selective restoration of earlier versions of missing or modified files.

### 5. Secure Backup

- AES-256-GCM authenticated encryption.

- PBKDF2-SHA256 password-based key derivation.

- 600,000 key derivation iterations.

- Cryptographically generated random salts and initialization vectors.

- Embedded SHA-256 integrity manifest.

- Password confirmation and minimum password length validation.

- Versioned RESTORA encrypted backup format (`.rst`).

### 6. Secure Backup Restoration

- Password-based backup decryption.

- Cryptographic authentication.

- Modified ciphertext detection.

- Embedded manifest validation.

- Restored file integrity verification.

- Downloadable restored ZIP archive.

Restoration is stopped when authentication or manifest verification fails.

## System Architecture

RESTORA uses a modular, browser-first architecture without a file-processing backend.

```mermaid
flowchart TD
    A[User selects local files] --> B[Web Interface]
    B --> C[Application Controller - app.mjs]
    C --> D[Web Worker - worker.mjs]
    D --> E[Core Engine - engine.mjs]
    D --> F[Advanced Inspector - inspector.mjs]
    F --> E
    E --> G[Web Crypto API]
    E --> H[Archive Processing]
    E --> I[PDF Boundary Extraction]
    D --> J[Structured Results]
    J --> C
    C --> K[Reports and Downloadable Files]
```

### Component Responsibilities

| Component | Responsibility |
| - | - |
| `index.html` | Website structure and application interface |
| `style.css` | Responsive design and result visualization |
| `app.mjs` | UI controller, validation, worker lifecycle and downloads |
| `worker.mjs` | Processing orchestration and operation routing |
| `engine.mjs` | Binary analysis, hashing, archive processing and encryption |
| `inspector.mjs` | Advanced format identification and structural diagnostics |
| `tests/` | Automated unit, integration and regression tests |
| `demo/` | Synthetic demonstration files |
| `docs/` | Project documentation and release information |

## Technology Stack

| Technology | Purpose |
| - | - |
| HTML5 | Application structure |
| CSS3 | Responsive user interface |
| JavaScript ES Modules | Modular application implementation |
| Web Workers API | Background file processing |
| Web Crypto API | SHA-256, AES-GCM and PBKDF2 |
| File API | Local file access |
| Blob API | Downloadable output generation |
| DecompressionStream API | Supported ZIP decompression |
| Node.js Test Runner | Automated testing |
| Git and GitHub | Version control |
| GitHub Pages | Static website hosting |

The application does not require a database, paid API, backend server or external runtime framework.

## Security Architecture

RESTORA incorporates security controls across the application and processing layers.

| Security Control | Implementation |
| - | - |
| Confidentiality | Browser-local file processing |
| Authenticated encryption | AES-256-GCM |
| Password-based key derivation | PBKDF2-SHA256 |
| Content integrity | SHA-256 fingerprints |
| Archive corruption detection | CRC32 and size verification |
| Path validation | Rejection of unsafe archive paths |
| Resource restrictions | Input, expansion and entry-count limits |
| Processing isolation | Web Workers |
| Availability | Processing timeout and cancellation |
| DOM safety | Text-based rendering of untrusted values |
| Content Security Policy | Restriction of external resources and application network connections |
| Original file preservation | Separate generated outputs |

### Processing Limits

| Parameter | Limit |
| - | - |
| Standard input size | 10 MiB |
| Backup comparison | Two archives, up to 10 MiB each |
| Expanded archive size | 50 MiB |
| Maximum archive entries | 500 |
| Maximum secure backup input files | 499 |
| Maximum manifest size | 1 MiB |
| Processing timeout | 30 seconds |
| Minimum encryption password length | 12 characters |

Generated archives must also remain within the supported archive size limit.

## RESTORA Encrypted Backup Format

RESTORA uses a versioned binary container identified by the `RST1` signature.

| Field | Size |
| - | -: |
| Format signature (`RST1`) | 4 bytes |
| PBKDF2 salt | 16 bytes |
| AES-GCM initialization vector | 12 bytes |
| Encrypted archive | Variable |
| Authentication tag | 16 bytes |

The total encryption format overhead is 48 bytes.

The header is authenticated using AES-GCM additional authenticated data. The encrypted ZIP archive contains the selected files and an embedded `RESTORA-MANIFEST.json` integrity manifest.

### Encryption Workflow

```mermaid
flowchart TD
    A[Selected files] --> B[Generate SHA-256 manifest]
    B --> C[Create ZIP archive]
    C --> D[Generate random salt and IV]
    D --> E[Derive AES key using PBKDF2]
    E --> F[AES-256-GCM encryption]
    F --> G[Download backup.rst]
```

### Restoration Workflow

```mermaid
flowchart TD
    A[Encrypted RST backup] --> B[Validate format]
    B --> C[Derive key using supplied password]
    C --> D[Authenticate and decrypt]
    D --> E{Authentication successful?}
    E -->|No| F[Reject restoration]
    E -->|Yes| G[Verify archive entries]
    G --> H[Validate embedded manifest]
    H --> I{Integrity verified?}
    I -->|No| F
    I -->|Yes| J[Download restored ZIP]
```

## Getting Started

### Prerequisites

- A modern browser such as Google Chrome, Microsoft Edge or Firefox.

- Node.js 22 or later for automated testing.

- Python 3 for running the optional local development server.

- Git for cloning the repository.

### Local Installation

Clone the repository:

```bash
git clone https://github.com/parnikasarbahi/Restora.git
```

Navigate to the project directory:

```bash
cd Restora
```

Start a local HTTP server:

```bash
python -m http.server 8000
```

Open the following address in your browser:

```text
http://localhost:8000
```

The application should be served through localhost or HTTPS to support secure browser cryptography.

## Usage

### Inspect a File

1. Select **File Inspector**.

2. Choose one or more files.

3. Click **Run tool**.

4. Review detected formats, fingerprints, structural findings and binary headers.

5. Download the report or corrected-extension copies when available.

### Recover a File

1. Select **File Recovery**.

2. Choose a supported ZIP archive or PDF.

3. Run the recovery operation.

4. Review the reported findings and limitations.

5. Download available recovered files or PDF candidates.

### Verify a Backup

1. Select **Backup Assurance**.

2. Choose a ZIP archive.

3. Optionally provide a trusted JSON manifest.

4. Run verification.

5. Review integrity findings and download the generated report.

### Compare Backups

1. Select **Backup Comparison**.

2. Provide the older and newer ZIP archives.

3. Run the comparison.

4. Review file classifications.

5. Download available earlier file versions.

### Create an Encrypted Backup

1. Select **Secure Backup**.

2. Choose the files to protect.

3. Enter and confirm a strong password.

4. Run encryption.

5. Download the generated `.rst` backup.

### Restore an Encrypted Backup

1. Select **Restore Backup**.

2. Choose the encrypted `.rst` file.

3. Enter the original password.

4. Run restoration.

5. Download the restored ZIP after successful verification.

## Automated Testing

RESTORA uses the built-in Node.js testing framework to verify its processing functionality.

Run the complete test suite:

```bash
npm test
```

Run individual test suites:

```bash
node --test tests/engine.test.mjs
node --test tests/inspector.test.mjs
node --test tests/worker.test.mjs
```

### Test Coverage

| Category | Coverage |
| - | - |
| Binary identification | Supported signatures and unknown formats |
| Cryptographic hashing | Reference values and content changes |
| Archive processing | Roundtrip creation and extraction |
| Archive integrity | Corrupted and incomplete archives |
| Input validation | Invalid paths, malformed inputs and resource limits |
| File inspection | Extension, MIME and structural diagnostics |
| Backup manifests | Generation, validation and comparison |
| Backup comparison | All four change classifications |
| PDF extraction | Boundary recognition and invalid inputs |
| Encryption | Roundtrip restoration and randomization |
| Authentication | Incorrect passwords and modified ciphertext |
| Integration | Complete processing workflows |
| Regression | Demonstration fixtures and corrected-copy exports |

### Test Results

The initial complete regression run recorded 204 passing tests out of 205. The remaining test failed because of an incorrectly named demonstration manifest fixture.

After correcting the fixture filename, the independent regression rerun recorded:

| Metric | Result |
| - | -: |
| Total automated tests | 205 |
| Passed | 205 |
| Failed | 0 |
| Pass rate | 100% |

These results establish successful execution of the tested scenarios. They do not constitute an independent production security audit or comprehensive browser compatibility certification.

## Demonstration Files

The `demo/` directory contains synthetic files for reproducible evaluation.

| File | Demonstration |
| - | - |
| `sample.txt` | Basic file inspection |
| `copy.txt` | Duplicate content detection |
| `sample.pdf` | PDF identification |
| `wrong-extension.bin` | Extension mismatch detection |
| `pdf-with-extra-bytes.pdf` | PDF boundary extraction |
| `older.zip` | Archive recovery and verification |
| `newer.zip` | Backup comparison |
| `trusted-manifest.json` | Backup completeness verification |

## Screenshots

### Application Homepage

\<!-- Insert homepage screenshot here -->

### Advanced File Inspector

\<!-- Insert file inspection screenshot here -->

### File Recovery

\<!-- Insert recovery result screenshot here -->

### Backup Assurance and Comparison

\<!-- Insert backup verification and comparison screenshots here -->

### Secure Backup and Restoration

\<!-- Insert encryption and restoration screenshots here -->

## Privacy Policy

RESTORA is designed to process selected files locally within the browser.

- Selected file contents are not uploaded to a processing server.

- No account registration is required.

- The application does not maintain a file-storage database.

- Backup passwords are not intentionally stored permanently.

- Original input files are not overwritten.

- Generated files are downloaded directly through the browser.

Downloaded inspection reports may contain filenames, SHA-256 fingerprints and binary header previews. Users should review reports before sharing them.

The website hosting provider may receive ordinary website access information.

## Known Limitations

- PDF recovery is limited to supported boundary extraction scenarios.

- Complete PDF cross-reference reconstruction and page recovery are not implemented.

- ZIP recovery requires supported, readable archive structures.

- Unsupported compression methods and archive layouts may be rejected.

- File identification is not equivalent to complete structural validation.

- Office document recognition is based on internal package characteristics.

- RESTORA is not an antivirus or malware detection service.

- Deleted disk sectors and overwritten data cannot be recovered.

- Forgotten encryption passwords cannot be recovered.

- Large files are restricted by browser memory and application processing limits.

- The application has not undergone an independent production security audit.

## Future Enhancements

- Advanced PDF cross-reference reconstruction.

- ZIP recovery from damaged central directories.

- Additional archive format support.

- Metadata inspection and privacy sanitization.

- More comprehensive file-format validation.

- Streaming processing for larger files.

- Expanded browser-level automated testing.

- Independent security assessment.

## Ethical Use

RESTORA is intended for legitimate file inspection, recovery and backup protection.

Users should process only files they own or are authorized to access. The application does not attempt to bypass encryption, access restrictions or password protection.

Recovered files should not automatically be considered safe merely because they pass integrity checks.

## Academic Relevance

RESTORA demonstrates practical applications of concepts from Operating System Security and Application Security, including:

- Backup and recovery mechanisms.

- Confidentiality, integrity and availability.

- Cryptographic hashing.

- Authenticated encryption.

- Secure application design.

- Untrusted input validation.

- Resource management.

- Defensive programming.

- Security testing and troubleshooting.

## Project Author

**Parnika Sarbahi**

Course: CSSF4017P — OS, Application & Cloud Security

Project: Problem-Based Learning (PBL)

GitHub: [parnikasarbahi](https://github.com/parnikasarbahi)

## Acknowledgements

The project uses standardized browser APIs and established cryptographic algorithms.

AI-assisted development tools were used for architectural planning, code generation, debugging, testing assistance and documentation. Their contributions are acknowledged as part of the academic project disclosure.

## References

- [NIST FIPS 180-4 — Secure Hash Standard](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)

- [NIST SP 800-38D — Galois/Counter Mode](https://csrc.nist.gov/pubs/sp/800/38/d/final)

- [RFC 8018 — Password-Based Cryptography](https://www.rfc-editor.org/rfc/rfc8018)

- [MDN — Web Crypto API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API)

- [MDN — Web Workers API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Workers_API)

- [MDN — Content Security Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP)

- [PKWARE ZIP File Format Specification](https://support.pkware.com/pkzip/appnote)

- [OWASP File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)

---

**RESTORA — Inspect. Recover. Protect.**

Privacy-focused file recovery and backup assurance, directly in your browser.
