import test from 'node:test';
import assert from 'node:assert/strict';
import { File } from 'node:buffer';

import * as E from '../engine.mjs';
import { processJob } from '../worker.mjs';

// ======================================================
// TEST CONFIGURATION
// ======================================================

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const PASSWORD = 'Restora-Integration-Test-2026';

const HELLO_HASH =
    '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824';

const MANIFEST_NAME = 'RESTORA-MANIFEST.json';

// ======================================================
// TEST FIXTURES
// ======================================================

function bytes(value) {
    return encoder.encode(value);
}

function textFile(
    name,
    content,
    type = 'text/plain'
) {
    return new File(
        [content],
        name,
        { type }
    );
}

function binaryFile(
    name,
    data,
    type = 'application/octet-stream'
) {
    return new File(
        [data],
        name,
        { type }
    );
}

function entry(name, content) {
    return {
        name,
        data: bytes(content)
    };
}

function zipFile(name, entries) {
    return binaryFile(
        name,
        E.makeZip(entries),
        'application/zip'
    );
}

function findDownload(result, name) {
    const download = result.downloads.find(
        item => item.name === name
    );

    assert.ok(
        download,
        `Expected download: ${name}`
    );

    assert.ok(
        download.data instanceof Uint8Array,
        'Download must contain binary data'
    );

    return download;
}

function parseDownload(result, name) {
    const download = findDownload(
        result,
        name
    );

    return JSON.parse(
        decoder.decode(download.data)
    );
}

function corruptFirstEntry(archive) {
    const copy = archive.slice();

    const view = new DataView(
        copy.buffer,
        copy.byteOffset,
        copy.byteLength
    );

    const nameLength =
        view.getUint16(26, true);

    const extraLength =
        view.getUint16(28, true);

    const contentOffset =
        30 + nameLength + extraLength;

    const contentLength =
        view.getUint32(18, true);

    assert.ok(
        contentLength > 0,
        'Fixture must contain non-empty data'
    );

    copy[contentOffset] ^= 1;

    return copy;
}

async function createEncryptedFixture() {
    return processJob({
        mode: 'encrypt',

        files: [
            textFile(
                'notes.txt',
                'Important notes'
            ),

            textFile(
                'report.txt',
                'Project report'
            )
        ],

        password: PASSWORD
    });
}

// ======================================================
// REQUEST VALIDATION
// ======================================================

test('worker rejects missing requests', async () => {
    await assert.rejects(
        processJob(null),
        /invalid processing request/i
    );
});

test('worker rejects unsupported operations', async () => {
    await assert.rejects(
        processJob({
            mode: 'unsupported',

            files: [
                textFile('sample.txt', 'hello')
            ]
        }),

        /unsupported operation/i
    );
});

test('worker rejects empty file selections', async () => {
    await assert.rejects(
        processJob({
            mode: 'inspect',
            files: []
        }),

        /select at least one file/i
    );
});

test('worker rejects invalid file objects', async () => {
    await assert.rejects(
        processJob({
            mode: 'inspect',

            files: [
                {
                    name: 'invalid.txt',
                    size: 5
                }
            ]
        }),

        /invalid selected file/i
    );
});

test('worker rejects oversized individual files', async () => {
    const oversized = binaryFile(
        'large.bin',
        new Uint8Array(E.LIMIT + 1)
    );

    await assert.rejects(
        processJob({
            mode: 'inspect',
            files: [oversized]
        }),

        /size limit/i
    );
});

test('worker enforces combined input size limits', async () => {
    const first = binaryFile(
        'first.bin',
        new Uint8Array(E.LIMIT)
    );

    const second = textFile(
        'second.txt',
        'extra'
    );

    await assert.rejects(
        processJob({
            mode: 'inspect',
            files: [first, second]
        }),

        /combined file size/i
    );
});

test('worker enforces maximum file count', async () => {
    const files = Array.from(
        { length: E.MAX_ENTRIES + 1 },

        (_, index) =>
            textFile(
                `file-${index}.txt`,
                ''
            )
    );

    await assert.rejects(
        processJob({
            mode: 'inspect',
            files
        }),

        /too many selected files/i
    );
});

test('recovery requires exactly one file', async () => {
    await assert.rejects(
        processJob({
            mode: 'recover',

            files: [
                textFile('a.txt', 'a'),
                textFile('b.txt', 'b')
            ]
        }),

        /exactly one file/i
    );
});

test('comparison requires exactly two archives', async () => {
    await assert.rejects(
        processJob({
            mode: 'compare',

            files: [
                zipFile('backup.zip', [])
            ]
        }),

        /older and a newer zip archive/i
    );
});

test('worker rejects inconsistent file sizes', async () => {
    const invalidFile = {
        name: 'sample.txt',
        size: 100,

        async arrayBuffer() {
            return bytes('hello').buffer;
        }
    };

    await assert.rejects(
        processJob({
            mode: 'inspect',
            files: [invalidFile]
        }),

        /file size is invalid/i
    );
});

// ======================================================
// FILE INSPECTOR
// ======================================================

test('inspector reports correct file information', async () => {
    const result = await processJob({
        mode: 'inspect',

        files: [
            textFile(
                'sample.txt',
                'hello'
            )
        ]
    });

    assert.equal(result.report.total, 1);
    assert.equal(result.report.unique, 1);
    assert.equal(result.report.duplicates, 0);

    const inspected =
        result.report.entries[0];

    assert.equal(inspected.name, 'sample.txt');
    assert.equal(inspected.size, 5);
    assert.equal(inspected.mime, 'text/plain');

    assert.equal(
        inspected.format,
        'Possible text'
    );

    assert.equal(
        inspected.sha256,
        HELLO_HASH
    );

    assert.equal(
        inspected.signature,
        '68656c6c6f'
    );

    assert.equal(inspected.duplicate, false);
    assert.equal(inspected.duplicateOf, null);
});

test('inspector identifies duplicate file contents', async () => {
    const result = await processJob({
        mode: 'inspect',

        files: [
            textFile('original.txt', 'hello'),
            textFile('copy.txt', 'hello'),
            textFile('different.txt', 'different')
        ]
    });

    assert.equal(result.report.total, 3);
    assert.equal(result.report.unique, 2);
    assert.equal(result.report.duplicates, 1);

    const duplicate =
        result.report.entries[1];

    assert.equal(duplicate.duplicate, true);

    assert.equal(
        duplicate.duplicateOf,
        'original.txt'
    );

    assert.equal(
        duplicate.sha256,
        result.report.entries[0].sha256
    );
});

test('inspector identifies files independently of extensions', async () => {
    const result = await processJob({
        mode: 'inspect',

        files: [
            binaryFile(
                'unknown.bin',
                bytes('%PDF-1.7')
            )
        ]
    });

    assert.equal(
        result.report.entries[0].format,
        'PDF'
    );
});

test('inspector handles empty files', async () => {
    const result = await processJob({
        mode: 'inspect',

        files: [
            textFile('empty.txt', '')
        ]
    });

    assert.equal(
        result.report.entries[0].size,
        0
    );

    assert.equal(
        result.report.entries[0].format,
        'Unknown'
    );
});

test('inspector produces a downloadable JSON report', async () => {
    const result = await processJob({
        mode: 'inspect',

        files: [
            textFile('sample.txt', 'hello')
        ]
    });

    const report = parseDownload(
        result,
        'restora-report.json'
    );

    assert.deepEqual(
        report,
        result.report
    );
});

test('inspector reports actual processing duration', async () => {
    const result = await processJob({
        mode: 'inspect',

        files: [
            textFile('sample.txt', 'hello')
        ]
    });

    assert.equal(
        result.report.operation,
        'inspect'
    );

    assert.equal(
        result.report.processingLocation,
        'browser-local'
    );

    assert.ok(
        Number.isFinite(
            result.report.processingTimeMs
        )
    );

    assert.ok(
        result.report.processingTimeMs >= 0
    );
});

// ======================================================
// ZIP RECOVERY
// ======================================================

test('ZIP recovery exports verified files', async () => {
    const originals = [
        entry('first.txt', 'first'),
        entry('second.txt', 'second')
    ];

    const result = await processJob({
        mode: 'recover',

        files: [
            zipFile(
                'backup.zip',
                originals
            )
        ]
    });

    assert.equal(result.report.format, 'ZIP');
    assert.equal(result.report.total, 2);
    assert.equal(result.report.verified, 2);
    assert.equal(result.report.failed, 0);

    assert.equal(
        result.report.readablePercentage,
        100
    );

    assert.equal(
        result.report.status,
        'all-entries-verified'
    );

    const recovered = findDownload(
        result,
        'recovered.zip'
    );

    const rows = await E.readZip(
        recovered.data
    );

    assert.equal(rows.length, 2);

    for (let i = 0; i < originals.length; i++) {
        assert.equal(rows[i].status, 'verified');

        assert.equal(
            rows[i].name,
            originals[i].name
        );

        assert.deepEqual(
            rows[i].data,
            originals[i].data
        );
    }
});

test('ZIP recovery preserves readable entries from a damaged fixture', async () => {
    const archive = E.makeZip([
        entry('damaged.txt', 'damaged content'),
        entry('healthy.txt', 'healthy content')
    ]);

    const damaged = corruptFirstEntry(
        archive
    );

    const result = await processJob({
        mode: 'recover',

        files: [
            binaryFile(
                'damaged.zip',
                damaged,
                'application/zip'
            )
        ]
    });

    assert.equal(result.report.total, 2);
    assert.equal(result.report.verified, 1);
    assert.equal(result.report.failed, 1);

    assert.equal(
        result.report.readablePercentage,
        50
    );

    assert.equal(
        result.report.status,
        'partially-readable'
    );

    const recovered = findDownload(
        result,
        'recovered.zip'
    );

    const rows = await E.readZip(
        recovered.data
    );

    assert.equal(rows.length, 1);
    assert.equal(rows[0].name, 'healthy.txt');

    assert.equal(
        decoder.decode(rows[0].data),
        'healthy content'
    );

    assert.ok(
        !result.downloads.some(
            item => item.name === 'damaged.txt'
        )
    );
});

test('ZIP recovery does not export failed entries', async () => {
    const archive = E.makeZip([
        entry('damaged.txt', 'content')
    ]);

    const result = await processJob({
        mode: 'recover',

        files: [
            binaryFile(
                'damaged.zip',
                corruptFirstEntry(archive)
            )
        ]
    });

    assert.equal(result.report.verified, 0);
    assert.equal(result.report.failed, 1);

    assert.equal(
        result.report.status,
        'no-verified-entries'
    );

    assert.equal(result.downloads.length, 1);

    assert.equal(
        result.downloads[0].name,
        'restora-report.json'
    );
});

test('ZIP recovery handles empty archives honestly', async () => {
    const result = await processJob({
        mode: 'recover',

        files: [
            zipFile('empty.zip', [])
        ]
    });

    assert.equal(result.report.status, 'empty');
    assert.equal(result.report.total, 0);

    assert.equal(
        result.report.readablePercentage,
        null
    );
});

test('ZIP recovery avoids duplicate individual download names', async () => {
    const result = await processJob({
        mode: 'recover',

        files: [
            zipFile(
                'backup.zip',

                [
                    entry('first/report.txt', 'first'),
                    entry('second/report.txt', 'second')
                ]
            )
        ]
    });

    const names = result.downloads.map(
        download => download.name.toLowerCase()
    );

    assert.equal(
        new Set(names).size,
        names.length
    );

    findDownload(result, 'report.txt');
    findDownload(result, 'report (2).txt');
});

test('ZIP recovery preserves the original input', async () => {
    const archive = E.makeZip([
        entry('sample.txt', 'hello')
    ]);

    const original = archive.slice();

    await processJob({
        mode: 'recover',

        files: [
            binaryFile('backup.zip', archive)
        ]
    });

    assert.deepEqual(archive, original);
});

// ======================================================
// PDF BOUNDARY EXTRACTION
// ======================================================

test('PDF recovery exports an extracted candidate', async () => {
    const content =
        'prefix%PDF-1.4\nstartxref\n10\n%%EOFjunk';

    const result = await processJob({
        mode: 'recover',

        files: [
            binaryFile(
                'damaged.pdf',
                bytes(content)
            )
        ]
    });

    assert.equal(result.report.format, 'PDF');

    assert.equal(
        result.report.status,
        'candidate-extracted'
    );

    assert.equal(
        result.report.removedBytes,
        10
    );

    assert.equal(
        result.report.structurallyVerified,
        false
    );

    const candidate = findDownload(
        result,
        'candidate.pdf'
    );

    assert.equal(
        decoder.decode(candidate.data),

        '%PDF-1.4\nstartxref\n10\n%%EOF'
    );
});

test('PDF recovery rejects incomplete boundaries', async () => {
    await assert.rejects(
        processJob({
            mode: 'recover',

            files: [
                binaryFile(
                    'incomplete.pdf',
                    bytes('%PDF-1.7\nstartxref\n10')
                )
            ]
        }),

        /no complete pdf boundary/i
    );
});

test('recovery rejects unsupported recognized formats', async () => {
    const pngSignature = new Uint8Array([
        0x89, 0x50, 0x4e, 0x47,
        0x0d, 0x0a, 0x1a, 0x0a
    ]);

    await assert.rejects(
        processJob({
            mode: 'recover',

            files: [
                binaryFile(
                    'image.png',
                    pngSignature
                )
            ]
        }),

        /recovery is not supported/i
    );
});

// ======================================================
// BACKUP ASSURANCE
// ======================================================

test('backup assurance verifies a valid archive', async () => {
    const result = await processJob({
        mode: 'verify',

        files: [
            zipFile(
                'backup.zip',

                [
                    entry('sample.txt', 'hello')
                ]
            )
        ]
    });

    assert.equal(result.report.verified, 1);
    assert.equal(result.report.failed, 0);

    assert.match(
        result.report.completeness,
        /unknown/i
    );

    const manifest = parseDownload(
        result,
        'manifest.json'
    );

    assert.deepEqual(manifest, [
        {
            name: 'sample.txt',
            size: 5,
            sha256: HELLO_HASH
        }
    ]);
});

test('backup assurance verifies a matching manifest', async () => {
    const originals = [
        entry('sample.txt', 'hello')
    ];

    const expected = await E.manifest(
        originals
    );

    const result = await processJob({
        mode: 'verify',

        files: [
            zipFile('backup.zip', originals)
        ],

        expected
    });

    const verification =
        result.report.manifestVerification;

    assert.equal(verification.valid, true);
    assert.equal(verification.verified, 1);
    assert.equal(verification.missing, 0);
    assert.equal(verification.modified, 0);
    assert.equal(verification.corrupted, 0);
});

test('backup assurance detects missing expected files', async () => {
    const expected = await E.manifest([
        entry('present.txt', 'present'),
        entry('missing.txt', 'missing')
    ]);

    const result = await processJob({
        mode: 'verify',

        files: [
            zipFile(
                'backup.zip',

                [
                    entry('present.txt', 'present')
                ]
            )
        ],

        expected
    });

    const verification =
        result.report.manifestVerification;

    assert.equal(verification.valid, false);
    assert.equal(verification.verified, 1);
    assert.equal(verification.missing, 1);
    assert.equal(verification.corrupted, 0);
});

test('backup assurance detects modified content', async () => {
    const expected = await E.manifest([
        entry('sample.txt', 'original')
    ]);

    const result = await processJob({
        mode: 'verify',

        files: [
            zipFile(
                'backup.zip',

                [
                    entry('sample.txt', 'modified')
                ]
            )
        ],

        expected
    });

    assert.equal(
        result.report.manifestVerification.valid,
        false
    );

    assert.equal(
        result.report.manifestVerification.modified,
        1
    );
});

test('backup assurance distinguishes corrupted and missing entries', async () => {
    const originals = [
        entry('damaged.txt', 'damaged content'),
        entry('healthy.txt', 'healthy content')
    ];

    const expected = await E.manifest(
        originals
    );

    const archive = corruptFirstEntry(
        E.makeZip(originals)
    );

    const result = await processJob({
        mode: 'verify',

        files: [
            binaryFile('backup.zip', archive)
        ],

        expected
    });

    const verification =
        result.report.manifestVerification;

    assert.equal(verification.valid, false);
    assert.equal(verification.verified, 1);
    assert.equal(verification.corrupted, 1);
    assert.equal(verification.missing, 0);

    assert.equal(
        verification.results.find(
            item => item.name === 'damaged.txt'
        ).status,

        'corrupted'
    );
});

test('backup assurance rejects malformed manifests', async () => {
    await assert.rejects(
        processJob({
            mode: 'verify',

            files: [
                zipFile('backup.zip', [])
            ],

            expected: {
                invalid: true
            }
        }),

        /invalid manifest/i
    );
});

test('generated manifests contain only verified entries', async () => {
    const archive = corruptFirstEntry(
        E.makeZip([
            entry('damaged.txt', 'damaged'),
            entry('healthy.txt', 'healthy')
        ])
    );

    const result = await processJob({
        mode: 'verify',

        files: [
            binaryFile('backup.zip', archive)
        ]
    });

    const manifest = parseDownload(
        result,
        'manifest.json'
    );

    assert.equal(manifest.length, 1);
    assert.equal(manifest[0].name, 'healthy.txt');
});

// ======================================================
// BACKUP COMPARISON
// ======================================================

test('comparison classifies all supported file changes', async () => {
    const older = zipFile(
        'older.zip',

        [
            entry('same.txt', 'same'),
            entry('changed.txt', 'old'),
            entry('removed.txt', 'removed')
        ]
    );

    const newer = zipFile(
        'newer.zip',

        [
            entry('same.txt', 'same'),
            entry('changed.txt', 'new'),
            entry('added.txt', 'added')
        ]
    );

    const result = await processJob({
        mode: 'compare',
        files: [older, newer]
    });

    assert.equal(result.report.added, 1);
    assert.equal(result.report.missing, 1);
    assert.equal(result.report.modified, 1);
    assert.equal(result.report.unchanged, 1);

    assert.equal(
        result.report.olderBackup,
        'older.zip'
    );

    assert.equal(
        result.report.newerBackup,
        'newer.zip'
    );

    const statuses = Object.fromEntries(
        result.report.entries.map(
            item => [item.name, item.status]
        )
    );

    assert.deepEqual(statuses, {
        'added.txt': 'added',
        'changed.txt': 'modified',
        'removed.txt': 'missing',
        'same.txt': 'unchanged'
    });
});

test('comparison exports earlier versions of changed files', async () => {
    const result = await processJob({
        mode: 'compare',

        files: [
            zipFile(
                'older.zip',

                [
                    entry('report.txt', 'old report'),
                    entry('missing.txt', 'old file')
                ]
            ),

            zipFile(
                'newer.zip',

                [
                    entry('report.txt', 'new report')
                ]
            )
        ]
    });

    assert.equal(
        result.report.recoverableEarlierVersions,
        2
    );

    const recovered = findDownload(
        result,
        'earlier-versions.zip'
    );

    const rows = await E.readZip(
        recovered.data
    );

    assert.equal(rows.length, 2);

    const contents = Object.fromEntries(
        rows.map(row => [
            row.name,
            decoder.decode(row.data)
        ])
    );

    assert.deepEqual(contents, {
        'report.txt': 'old report',
        'missing.txt': 'old file'
    });
});

test('comparison identifies duplicate content groups', async () => {
    const result = await processJob({
        mode: 'compare',

        files: [
            zipFile(
                'older.zip',

                [
                    entry('original.txt', 'hello'),
                    entry('copy.txt', 'hello')
                ]
            ),

            zipFile(
                'newer.zip',

                [
                    entry('original.txt', 'hello')
                ]
            )
        ]
    });

    assert.equal(
        result.report.duplicates.older.length,
        1
    );

    assert.equal(
        result.report.duplicates.newer.length,
        0
    );

    const group =
        result.report.duplicates.older[0];

    assert.equal(group.count, 2);
    assert.equal(group.sha256, HELLO_HASH);

    assert.deepEqual(
        [...group.names].sort(),

        ['copy.txt', 'original.txt']
    );
});

test('comparison rejects damaged backup archives', async () => {
    const damaged = corruptFirstEntry(
        E.makeZip([
            entry('sample.txt', 'hello')
        ])
    );

    await assert.rejects(
        processJob({
            mode: 'compare',

            files: [
                binaryFile('older.zip', damaged),

                zipFile(
                    'newer.zip',

                    [
                        entry('sample.txt', 'hello')
                    ]
                )
            ]
        }),

        /both archives must pass entry verification/i
    );
});

test('comparison supports identical archives', async () => {
    const originals = [
        entry('sample.txt', 'hello')
    ];

    const result = await processJob({
        mode: 'compare',

        files: [
            zipFile('older.zip', originals),
            zipFile('newer.zip', originals)
        ]
    });

    assert.equal(result.report.added, 0);
    assert.equal(result.report.missing, 0);
    assert.equal(result.report.modified, 0);
    assert.equal(result.report.unchanged, 1);

    assert.equal(
        result.report.recoverableEarlierVersions,
        0
    );

    assert.equal(result.downloads.length, 1);
});

// ======================================================
// SECURE BACKUP CREATION
// ======================================================

test('secure backup produces an encrypted RST1 file', async () => {
    const result = await createEncryptedFixture();

    assert.equal(result.report.format, 'RST1');

    assert.equal(
        result.report.encryption,
        'AES-256-GCM'
    );

    assert.equal(
        result.report.keyDerivation,
        'PBKDF2-SHA256'
    );

    assert.equal(
        result.report.iterations,
        600000
    );

    assert.equal(result.report.fileCount, 2);

    const encrypted = findDownload(
        result,
        'backup.rst'
    );

    assert.equal(
        E.identify(encrypted.data),
        'Restora encrypted backup'
    );
});

test('secure backup includes an integrity manifest', async () => {
    const result = await createEncryptedFixture();

    const encrypted = findDownload(
        result,
        'backup.rst'
    );

    const archive = await E.decrypt(
        encrypted.data,
        PASSWORD
    );

    const rows = await E.readZip(archive);

    const manifestRow = rows.find(
        row => row.name === MANIFEST_NAME
    );

    assert.ok(manifestRow);

    assert.equal(
        manifestRow.status,
        'verified'
    );

    const expected = JSON.parse(
        decoder.decode(manifestRow.data)
    );

    const originals = rows.filter(
        row => row.name !== MANIFEST_NAME
    );

    const verification =
        await E.verifyManifest(
            expected,
            originals
        );

    assert.equal(verification.valid, true);
    assert.equal(verification.verified, 2);
});

test('secure backup rejects short passwords', async () => {
    await assert.rejects(
        processJob({
            mode: 'encrypt',

            files: [
                textFile('sample.txt', 'hello')
            ],

            password: 'short'
        }),

        /at least 12 characters/i
    );
});

test('secure backup rejects missing passwords', async () => {
    await assert.rejects(
        processJob({
            mode: 'encrypt',

            files: [
                textFile('sample.txt', 'hello')
            ]
        }),

        /password is required/i
    );
});

test('secure backup rejects reserved manifest filenames', async () => {
    await assert.rejects(
        processJob({
            mode: 'encrypt',

            files: [
                textFile(
                    MANIFEST_NAME,
                    '{}'
                )
            ],

            password: PASSWORD
        }),

        /reserved manifest name/i
    );
});

test('secure backup rejects duplicate file paths', async () => {
    await assert.rejects(
        processJob({
            mode: 'encrypt',

            files: [
                textFile('same.txt', 'first'),
                textFile('same.txt', 'second')
            ],

            password: PASSWORD
        }),

        /duplicate/i
    );
});

test('secure backup reserves an entry for its manifest', async () => {
    const files = Array.from(
        { length: E.MAX_ENTRIES },

        (_, index) =>
            textFile(
                `file-${index}.txt`,
                ''
            )
    );

    await assert.rejects(
        processJob({
            mode: 'encrypt',
            files,
            password: PASSWORD
        }),

        /reserved for the manifest/i
    );
});

// ======================================================
// ENCRYPTED BACKUP RESTORATION
// ======================================================

test('restoration reproduces original file contents', async () => {
    const created = await createEncryptedFixture();

    const encrypted = findDownload(
        created,
        'backup.rst'
    );

    const result = await processJob({
        mode: 'restore',

        files: [
            binaryFile(
                'backup.rst',
                encrypted.data
            )
        ],

        password: PASSWORD
    });

    assert.equal(
        result.report.status,
        'restored-and-verified'
    );

    assert.equal(
        result.report.authenticated,
        true
    );

    assert.equal(result.report.fileCount, 2);

    assert.equal(
        result.report.verification.valid,
        true
    );

    const restored = findDownload(
        result,
        'restored.zip'
    );

    const rows = await E.readZip(
        restored.data
    );

    const contents = Object.fromEntries(
        rows.map(row => [
            row.name,
            decoder.decode(row.data)
        ])
    );

    assert.deepEqual(contents, {
        'notes.txt': 'Important notes',
        'report.txt': 'Project report'
    });

    assert.ok(
        !rows.some(
            row => row.name === MANIFEST_NAME
        )
    );
});

test('restoration rejects incorrect passwords', async () => {
    const created = await createEncryptedFixture();

    const encrypted = findDownload(
        created,
        'backup.rst'
    );

    await assert.rejects(
        processJob({
            mode: 'restore',

            files: [
                binaryFile(
                    'backup.rst',
                    encrypted.data
                )
            ],

            password: 'incorrect-password'
        }),

        /incorrect password or modified backup/i
    );
});

test('restoration rejects modified encrypted content', async () => {
    const created = await createEncryptedFixture();

    const encrypted = findDownload(
        created,
        'backup.rst'
    );

    const modified = encrypted.data.slice();

    modified[modified.length - 1] ^= 1;

    await assert.rejects(
        processJob({
            mode: 'restore',

            files: [
                binaryFile(
                    'backup.rst',
                    modified
                )
            ],

            password: PASSWORD
        }),

        /incorrect password or modified backup/i
    );
});

test('restoration rejects backups without manifests', async () => {
    const archive = E.makeZip([
        entry('sample.txt', 'hello')
    ]);

    const encrypted = await E.encrypt(
        archive,
        PASSWORD
    );

    await assert.rejects(
        processJob({
            mode: 'restore',

            files: [
                binaryFile(
                    'backup.rst',
                    encrypted
                )
            ],

            password: PASSWORD
        }),

        /manifest is missing or ambiguous/i
    );
});

test('restoration rejects invalid embedded manifests', async () => {
    const archive = E.makeZip([
        entry('sample.txt', 'hello'),

        entry(
            MANIFEST_NAME,
            'invalid JSON'
        )
    ]);

    const encrypted = await E.encrypt(
        archive,
        PASSWORD
    );

    await assert.rejects(
        processJob({
            mode: 'restore',

            files: [
                binaryFile(
                    'backup.rst',
                    encrypted
                )
            ],

            password: PASSWORD
        }),

        /backup manifest is invalid/i
    );
});

test('restoration rejects embedded manifest mismatches', async () => {
    const expected = await E.manifest([
        entry('sample.txt', 'original')
    ]);

    const archive = E.makeZip([
        entry('sample.txt', 'modified'),

        entry(
            MANIFEST_NAME,
            JSON.stringify(expected)
        )
    ]);

    const encrypted = await E.encrypt(
        archive,
        PASSWORD
    );

    await assert.rejects(
        processJob({
            mode: 'restore',

            files: [
                binaryFile(
                    'backup.rst',
                    encrypted
                )
            ],

            password: PASSWORD
        }),

        /backup manifest mismatch/i
    );
});

// ======================================================
// REPORTING AND PRIVACY
// ======================================================

test('archive reports exclude raw binary file contents', async () => {
    const result = await processJob({
        mode: 'verify',

        files: [
            zipFile(
                'backup.zip',

                [
                    entry(
                        'sample.txt',
                        'private content'
                    )
                ]
            )
        ]
    });

    for (const row of result.report.entries) {
        assert.equal(
            Object.hasOwn(row, 'data'),
            false
        );
    }
});

test('secure backup reports do not expose passwords', async () => {
    const result = await createEncryptedFixture();

    const serialized = JSON.stringify(
        result.report
    );

    assert.ok(
        !serialized.includes(PASSWORD)
    );

    const report = findDownload(
        result,
        'restora-report.json'
    );

    assert.ok(
        !decoder.decode(report.data).includes(
            PASSWORD
        )
    );
});

test('reports contain consistent operation metadata', async () => {
    const result = await processJob({
        mode: 'verify',

        files: [
            zipFile('backup.zip', [])
        ]
    });

    assert.equal(
        result.report.operation,
        'verify'
    );

    assert.equal(
        result.report.processingLocation,
        'browser-local'
    );

    assert.ok(
        Number.isFinite(
            result.report.processingTimeMs
        )
    );

    assert.ok(
        result.report.processingTimeMs >= 0
    );

    assert.deepEqual(
        parseDownload(
            result,
            'restora-report.json'
        ),

        result.report
    );
});