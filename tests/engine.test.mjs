import test from 'node:test';
import assert from 'node:assert/strict';

import * as E from '../engine.mjs';

// ======================================================
// TEST UTILITIES
// ======================================================

const encoder = new TextEncoder();

const bytes = value => encoder.encode(value);

const file = (name, content) => ({
    name,
    data: bytes(content)
});

const PASSWORD = 'Restora-Test-Password-2026';

const HELLO_HASH =
    '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824';

const EMPTY_HASH =
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

// ======================================================
// HASHING AND BINARY UTILITIES
// ======================================================

test('SHA-256 produces the expected fingerprint', async () => {
    assert.equal(
        await E.hash(bytes('hello')),
        HELLO_HASH
    );
});

test('SHA-256 supports empty files', async () => {
    assert.equal(
        await E.hash(new Uint8Array()),
        EMPTY_HASH
    );
});

test('identical content produces identical hashes', async () => {
    const first = await E.hash(bytes('same content'));
    const second = await E.hash(bytes('same content'));

    assert.equal(first, second);
});

test('modified content produces a different hash', async () => {
    const first = await E.hash(bytes('original'));
    const second = await E.hash(bytes('modified'));

    assert.notEqual(first, second);
});

test('hash rejects invalid binary input', async () => {
    await assert.rejects(
        E.hash('not binary'),
        TypeError
    );
});

test('hexadecimal conversion preserves leading zeros', () => {
    assert.equal(
        E.hex(new Uint8Array([0, 1, 15, 255])),
        '00010fff'
    );
});

test('CRC32 matches the standard reference checksum', () => {
    assert.equal(
        E.crc32(bytes('123456789')),
        0xcbf43926
    );
});

test('CRC32 supports empty binary input', () => {
    assert.equal(
        E.crc32(new Uint8Array()),
        0
    );
});

// ======================================================
// FILE SIGNATURE IDENTIFICATION
// ======================================================

test('recognizes PDF signatures', () => {
    assert.equal(
        E.identify(bytes('%PDF-1.7')),
        'PDF'
    );
});

test('recognizes PNG signatures', () => {
    const data = new Uint8Array([
        0x89, 0x50, 0x4e, 0x47,
        0x0d, 0x0a, 0x1a, 0x0a
    ]);

    assert.equal(E.identify(data), 'PNG');
});

test('recognizes JPEG signatures', () => {
    const data = new Uint8Array([
        0xff, 0xd8, 0xff, 0xe0
    ]);

    assert.equal(E.identify(data), 'JPEG');
});

test('recognizes generated ZIP archives', () => {
    const archive = E.makeZip([
        file('sample.txt', 'hello')
    ]);

    assert.equal(
        E.identify(archive),
        'ZIP'
    );
});

test('recognizes GIF signatures', () => {
    assert.equal(
        E.identify(bytes('GIF87a')),
        'GIF'
    );

    assert.equal(
        E.identify(bytes('GIF89a')),
        'GIF'
    );
});

test('recognizes BMP signatures', () => {
    assert.equal(
        E.identify(bytes('BM')),
        'BMP'
    );
});

test('recognizes WebP signatures', () => {
    const data = new Uint8Array([
        0x52, 0x49, 0x46, 0x46,
        0x00, 0x00, 0x00, 0x00,
        0x57, 0x45, 0x42, 0x50
    ]);

    assert.equal(E.identify(data), 'WebP');
});

test('recognizes GZIP signatures', () => {
    assert.equal(
        E.identify(new Uint8Array([0x1f, 0x8b])),
        'GZIP'
    );
});

test('recognizes 7-Zip signatures', () => {
    const data = new Uint8Array([
        0x37, 0x7a, 0xbc,
        0xaf, 0x27, 0x1c
    ]);

    assert.equal(E.identify(data), '7-Zip');
});

test('recognizes RAR signatures', () => {
    const data = new Uint8Array([
        0x52, 0x61, 0x72,
        0x21, 0x1a, 0x07
    ]);

    assert.equal(E.identify(data), 'RAR');
});

test('recognizes SQLite signatures', () => {
    assert.equal(
        E.identify(bytes('SQLite format 3\0')),
        'SQLite'
    );
});

test('recognizes Restora encrypted backup signatures', () => {
    assert.equal(
        E.identify(bytes('RST1')),
        'Restora encrypted backup'
    );
});

test('recognizes possible plain text', () => {
    assert.equal(
        E.identify(bytes('Hello from Restora')),
        'Possible text'
    );
});

test('unknown binary content is not misclassified', () => {
    assert.equal(
        E.identify(new Uint8Array([0, 255, 128, 0])),
        'Unknown'
    );
});

test('empty input is classified as unknown', () => {
    assert.equal(
        E.identify(new Uint8Array()),
        'Unknown'
    );
});

test('file identification rejects invalid input', () => {
    assert.throws(
        () => E.identify(null),
        TypeError
    );
});

// ======================================================
// FILE PATH VALIDATION
// ======================================================

test('accepts normal relative file paths', () => {
    const paths = [
        'document.pdf',
        'folder/document.txt',
        'project/src/main.js',
        'my documents/report.pdf',
        'folder/.gitignore',
        'resume-final.docx'
    ];

    for (const path of paths) {
        assert.equal(
            E.safePath(path),
            true,
            `Expected valid path: ${path}`
        );
    }
});

test('rejects unsafe and non-portable file paths', () => {
    const paths = [
        '',
        '../document.txt',
        'folder/../document.txt',
        '/document.txt',
        'folder\\document.txt',
        'C:/document.txt',
        './document.txt',
        'folder//document.txt',
        'CON.txt',
        'PRN',
        'AUX.txt',
        'NUL',
        'COM1.txt',
        'LPT1.txt',
        'document.',
        'document ',
        'file?.txt',
        'file*.txt',
        'file:name.txt',
        'file\0.txt',
        'file\n.txt'
    ];

    for (const path of paths) {
        assert.equal(
            E.safePath(path),
            false,
            `Expected unsafe path: ${JSON.stringify(path)}`
        );
    }
});

test('rejects invalid path data types', () => {
    for (const value of [null, undefined, 123, {}]) {
        assert.equal(E.safePath(value), false);
    }
});

test('rejects paths exceeding the filename limit', () => {
    assert.equal(
        E.safePath('a'.repeat(1025)),
        false
    );
});

// ======================================================
// ZIP ARCHIVE CREATION AND RESTORATION
// ======================================================

test('ZIP roundtrip preserves file content', async () => {
    const original = file('sample.txt', 'hello');

    const archive = E.makeZip([original]);

    const rows = await E.readZip(archive);

    assert.equal(rows.length, 1);
    assert.equal(rows[0].name, original.name);
    assert.equal(rows[0].status, 'verified');
    assert.deepEqual(rows[0].data, original.data);
    assert.equal(rows[0].sha256, HELLO_HASH);
});

test('ZIP roundtrip preserves multiple files', async () => {
    const originals = [
        file('first.txt', 'first'),
        file('second.txt', 'second'),
        file('third.txt', 'third')
    ];

    const rows = await E.readZip(
        E.makeZip(originals)
    );

    assert.equal(rows.length, originals.length);

    for (let i = 0; i < originals.length; i++) {
        assert.equal(rows[i].status, 'verified');
        assert.equal(rows[i].name, originals[i].name);
        assert.deepEqual(
            rows[i].data,
            originals[i].data
        );
    }
});

test('ZIP roundtrip preserves nested paths', async () => {
    const originals = [
        file('documents/report.txt', 'report'),
        file('backup/report.txt', 'older report')
    ];

    const rows = await E.readZip(
        E.makeZip(originals)
    );

    assert.deepEqual(
        rows.map(row => row.name),
        originals.map(entry => entry.name)
    );
});

test('ZIP roundtrip preserves Unicode filenames', async () => {
    const original = file(
        'documents/r\u00e9sum\u00e9.txt',
        'sample content'
    );

    const rows = await E.readZip(
        E.makeZip([original])
    );

    assert.equal(rows[0].status, 'verified');
    assert.equal(rows[0].name, original.name);
});

test('ZIP supports empty files', async () => {
    const rows = await E.readZip(
        E.makeZip([
            {
                name: 'empty.txt',
                data: new Uint8Array()
            }
        ])
    );

    assert.equal(rows[0].status, 'verified');
    assert.equal(rows[0].size, 0);
    assert.equal(rows[0].sha256, EMPTY_HASH);
});

test('ZIP supports empty archives', async () => {
    const rows = await E.readZip(
        E.makeZip([])
    );

    assert.deepEqual(rows, []);
});

test('ZIP creation preserves original input data', () => {
    const original = bytes('original content');
    const snapshot = original.slice();

    E.makeZip([
        {
            name: 'original.txt',
            data: original
        }
    ]);

    assert.deepEqual(original, snapshot);
});

// ======================================================
// ZIP INTEGRITY AND VALIDATION
// ======================================================

test('ZIP detects corrupted file content', async () => {
    const archive = E.makeZip([
        file('a.txt', 'hello')
    ]);

    // Alter a byte in this synthetic stored file.
    archive[35] ^= 1;

    const rows = await E.readZip(archive);

    assert.equal(rows[0].status, 'failed');
    assert.equal(rows[0].data, undefined);
    assert.equal(typeof rows[0].reason, 'string');
});

test('ZIP rejects incomplete archives', async () => {
    const archive = E.makeZip([
        file('sample.txt', 'hello')
    ]);

    await assert.rejects(
        E.readZip(archive.slice(0, -5))
    );
});

test('ZIP rejects unrelated binary content', async () => {
    await assert.rejects(
        E.readZip(bytes('This is not a ZIP archive'))
    );
});

test('ZIP creation rejects unsafe file paths', () => {
    assert.throws(() =>
        E.makeZip([
            file('../sample.txt', 'hello')
        ])
    );
});

test('ZIP creation rejects duplicate file paths', () => {
    assert.throws(() =>
        E.makeZip([
            file('sample.txt', 'first'),
            file('sample.txt', 'second')
        ])
    );
});

test('ZIP creation rejects invalid file data', () => {
    assert.throws(() =>
        E.makeZip([
            {
                name: 'sample.txt',
                data: 'not binary'
            }
        ])
    );
});

test('ZIP creation enforces entry-count limits', () => {
    const entries = Array.from(
        { length: E.MAX_ENTRIES + 1 },
        (_, index) => file(
            `file-${index}.txt`,
            ''
        )
    );

    assert.throws(() => E.makeZip(entries));
});

test('ZIP creation enforces generated archive limits', () => {
    assert.throws(() =>
        E.makeZip([
            {
                name: 'large.bin',
                data: new Uint8Array(E.LIMIT)
            }
        ])
    );
});

test('ZIP reading enforces input size limits', async () => {
    await assert.rejects(
        E.readZip(
            new Uint8Array(E.LIMIT + 1)
        )
    );
});

// ======================================================
// BACKUP MANIFEST GENERATION
// ======================================================

test('manifest records file names, sizes and hashes', async () => {
    const entries = await E.manifest([
        file('sample.txt', 'hello')
    ]);

    assert.deepEqual(entries, [
        {
            name: 'sample.txt',
            size: 5,
            sha256: HELLO_HASH
        }
    ]);
});

test('manifest supports an empty file collection', async () => {
    assert.deepEqual(
        await E.manifest([]),
        []
    );
});

test('manifest rejects duplicate file paths', async () => {
    await assert.rejects(
        E.manifest([
            file('sample.txt', 'first'),
            file('sample.txt', 'second')
        ])
    );
});

test('manifest rejects unsafe file paths', async () => {
    await assert.rejects(
        E.manifest([
            file('../sample.txt', 'hello')
        ])
    );
});

test('manifest validation rejects duplicate entries', () => {
    const entry = {
        name: 'sample.txt',
        size: 5,
        sha256: HELLO_HASH
    };

    assert.throws(() =>
        E.validateManifest([entry, entry])
    );
});

test('manifest validation rejects invalid hashes', () => {
    assert.throws(() =>
        E.validateManifest([
            {
                name: 'sample.txt',
                size: 5,
                sha256: 'invalid-hash'
            }
        ])
    );
});

test('manifest validation rejects invalid file sizes', () => {
    const invalidSizes = [
        -1,
        1.5,
        NaN,
        Infinity,
        E.EXPANDED + 1
    ];

    for (const size of invalidSizes) {
        assert.throws(() =>
            E.validateManifest([
                {
                    name: 'sample.txt',
                    size,
                    sha256: HELLO_HASH
                }
            ])
        );
    }
});

test('manifest validation rejects malformed structures', () => {
    for (const value of [null, {}, 'manifest', 123]) {
        assert.throws(() =>
            E.validateManifest(value)
        );
    }
});

// ======================================================
// BACKUP MANIFEST VERIFICATION
// ======================================================

test('manifest verifies unchanged files', async () => {
    const originals = [
        file('sample.txt', 'hello')
    ];

    const expected = await E.manifest(originals);

    const result = await E.verifyManifest(
        expected,
        originals
    );

    assert.equal(result.valid, true);
    assert.equal(result.expected, 1);
    assert.equal(result.verified, 1);
    assert.equal(result.missing, 0);
    assert.equal(result.modified, 0);
    assert.equal(result.unexpected, 0);
});

test('manifest detects modified files', async () => {
    const expected = await E.manifest([
        file('sample.txt', 'original')
    ]);

    const result = await E.verifyManifest(
        expected,
        [file('sample.txt', 'modified')]
    );

    assert.equal(result.valid, false);
    assert.equal(result.modified, 1);
    assert.equal(
        result.results[0].status,
        'modified'
    );
});

test('manifest detects missing files', async () => {
    const expected = await E.manifest([
        file('sample.txt', 'hello')
    ]);

    const result = await E.verifyManifest(
        expected,
        []
    );

    assert.equal(result.valid, false);
    assert.equal(result.missing, 1);
    assert.equal(
        result.results[0].status,
        'missing'
    );
});

test('manifest detects unexpected files', async () => {
    const expected = await E.manifest([
        file('sample.txt', 'hello')
    ]);

    const result = await E.verifyManifest(
        expected,
        [
            file('sample.txt', 'hello'),
            file('unexpected.txt', 'extra')
        ]
    );

    assert.equal(result.valid, false);
    assert.equal(result.verified, 1);
    assert.equal(result.unexpected, 1);
});

test('manifest reports mixed integrity results correctly', async () => {
    const expected = await E.manifest([
        file('unchanged.txt', 'same'),
        file('modified.txt', 'old'),
        file('missing.txt', 'missing')
    ]);

    const actual = [
        file('unchanged.txt', 'same'),
        file('modified.txt', 'new'),
        file('added.txt', 'added')
    ];

    const result = await E.verifyManifest(
        expected,
        actual
    );

    assert.equal(result.valid, false);
    assert.equal(result.expected, 3);
    assert.equal(result.verified, 1);
    assert.equal(result.modified, 1);
    assert.equal(result.missing, 1);
    assert.equal(result.unexpected, 1);
    assert.equal(result.results.length, 4);
});

// ======================================================
// BACKUP COMPARISON
// ======================================================

test('comparison identifies modified content', () => {
    const result = E.compare(
        [{ name: 'a', sha256: '1' }],
        [{ name: 'a', sha256: '2' }]
    );

    assert.deepEqual(result, [
        {
            name: 'a',
            status: 'modified',
            oldHash: '1',
            newHash: '2'
        }
    ]);
});

test('comparison identifies unchanged files', async () => {
    const entries = await E.manifest([
        file('sample.txt', 'hello')
    ]);

    const result = E.compare(entries, entries);

    assert.equal(result.length, 1);
    assert.equal(result[0].status, 'unchanged');
});

test('comparison identifies newly added files', async () => {
    const newer = await E.manifest([
        file('new.txt', 'new content')
    ]);

    const result = E.compare([], newer);

    assert.equal(result[0].status, 'added');
    assert.equal(result[0].oldHash, null);
    assert.equal(result[0].newHash, newer[0].sha256);
});

test('comparison identifies missing files', async () => {
    const older = await E.manifest([
        file('old.txt', 'old content')
    ]);

    const result = E.compare(older, []);

    assert.equal(result[0].status, 'missing');
    assert.equal(result[0].newHash, null);
    assert.equal(result[0].oldHash, older[0].sha256);
});

test('comparison classifies mixed backup changes', async () => {
    const older = await E.manifest([
        file('same.txt', 'same'),
        file('changed.txt', 'old'),
        file('removed.txt', 'removed')
    ]);

    const newer = await E.manifest([
        file('same.txt', 'same'),
        file('changed.txt', 'new'),
        file('added.txt', 'added')
    ]);

    const result = E.compare(older, newer);

    const statuses = Object.fromEntries(
        result.map(entry => [
            entry.name,
            entry.status
        ])
    );

    assert.deepEqual(statuses, {
        'added.txt': 'added',
        'changed.txt': 'modified',
        'removed.txt': 'missing',
        'same.txt': 'unchanged'
    });
});

test('comparison supports empty backup inventories', () => {
    assert.deepEqual(
        E.compare([], []),
        []
    );
});

test('comparison rejects duplicate file paths', () => {
    const entry = {
        name: 'sample.txt',
        sha256: HELLO_HASH
    };

    assert.throws(() =>
        E.compare([entry, entry], [])
    );
});

test('comparison rejects unsafe file paths', () => {
    assert.throws(() =>
        E.compare(
            [
                {
                    name: '../sample.txt',
                    sha256: HELLO_HASH
                }
            ],
            []
        )
    );
});

// ======================================================
// PDF BOUNDARY EXTRACTION
// ======================================================

test('PDF candidate removes surrounding unwanted bytes', () => {
    const original = bytes(
        'prefix%PDF-1.4\nstartxref\n10\n%%EOFjunk'
    );

    const result = E.pdfCandidate(original);

    assert.equal(result.removed, 10);

    assert.deepEqual(
        result.data,
        bytes('%PDF-1.4\nstartxref\n10\n%%EOF')
    );
});

test('PDF candidate preserves recognized boundaries', () => {
    const original = bytes(
        '%PDF-1.4\nstartxref\n10\n%%EOF'
    );

    const result = E.pdfCandidate(original);

    assert.equal(result.removed, 0);
    assert.deepEqual(result.data, original);
});

test('PDF candidate rejects missing EOF marker', () => {
    assert.throws(() =>
        E.pdfCandidate(
            bytes('%PDF-1.7\nstartxref\n10')
        )
    );
});

test('PDF candidate rejects missing trailer', () => {
    assert.throws(() =>
        E.pdfCandidate(
            bytes('%PDF-1.7\n%%EOF')
        )
    );
});

test('PDF candidate rejects unrelated content', () => {
    assert.throws(() =>
        E.pdfCandidate(bytes('not a PDF'))
    );
});

test('PDF candidate explicitly documents its limitations', () => {
    const result = E.pdfCandidate(
        bytes('%PDF-1.4\nstartxref\n10\n%%EOF')
    );

    assert.match(
        result.note,
        /not verified/i
    );
});

test('PDF candidate enforces input size limits', () => {
    assert.throws(() =>
        E.pdfCandidate(
            new Uint8Array(E.LIMIT + 1)
        )
    );
});

// ======================================================
// ENCRYPTION AND AUTHENTICATED RESTORATION
// ======================================================

test('encryption roundtrip preserves original data', async () => {
    const original = bytes(
        'Confidential Restora backup content'
    );

    const encrypted = await E.encrypt(
        original,
        PASSWORD
    );

    const restored = await E.decrypt(
        encrypted,
        PASSWORD
    );

    assert.deepEqual(restored, original);
});

test('encrypted backup contains the RST1 signature', async () => {
    const encrypted = await E.encrypt(
        bytes('sample'),
        PASSWORD
    );

    assert.equal(
        E.identify(encrypted),
        'Restora encrypted backup'
    );
});

test('encrypted backup has the expected format overhead', async () => {
    const original = bytes('hello');

    const encrypted = await E.encrypt(
        original,
        PASSWORD
    );

    assert.equal(
        encrypted.length,
        original.length + 48
    );
});

test('encryption uses fresh randomness for each backup', async () => {
    const original = bytes('identical content');

    const first = await E.encrypt(
        original,
        PASSWORD
    );

    const second = await E.encrypt(
        original,
        PASSWORD
    );

    assert.notDeepEqual(first, second);

    assert.deepEqual(
        await E.decrypt(first, PASSWORD),
        original
    );

    assert.deepEqual(
        await E.decrypt(second, PASSWORD),
        original
    );
});

test('decryption rejects an incorrect password', async () => {
    const encrypted = await E.encrypt(
        bytes('private content'),
        PASSWORD
    );

    await assert.rejects(
        E.decrypt(
            encrypted,
            'incorrect-password'
        )
    );
});

test('decryption rejects modified ciphertext', async () => {
    const encrypted = await E.encrypt(
        bytes('private content'),
        PASSWORD
    );

    const modified = encrypted.slice();

    modified[modified.length - 1] ^= 1;

    await assert.rejects(
        E.decrypt(modified, PASSWORD)
    );
});

test('decryption rejects incomplete encrypted backups', async () => {
    const encrypted = await E.encrypt(
        bytes('private content'),
        PASSWORD
    );

    await assert.rejects(
        E.decrypt(
            encrypted.slice(0, -1),
            PASSWORD
        )
    );
});

test('decryption rejects unsupported backup formats', async () => {
    await assert.rejects(
        E.decrypt(
            bytes('not an encrypted backup'),
            PASSWORD
        )
    );
});

test('encryption rejects empty passwords', async () => {
    await assert.rejects(
        E.encrypt(bytes('sample'), '')
    );
});

test('encryption rejects invalid binary input', async () => {
    await assert.rejects(
        E.encrypt('not binary', PASSWORD)
    );
});

test('encryption enforces backup size limits', async () => {
    await assert.rejects(
        E.encrypt(
            new Uint8Array(E.LIMIT + 1),
            PASSWORD
        )
    );
});

test('decryption enforces encrypted input size limits', async () => {
    await assert.rejects(
        E.decrypt(
            new Uint8Array(E.ENCRYPTED_LIMIT + 1),
            PASSWORD
        )
    );
});

// ======================================================
// END-TO-END ENGINE WORKFLOW
// ======================================================

test('complete encrypted backup workflow preserves integrity', async () => {
    const originals = [
        file('documents/report.txt', 'report content'),
        file('notes.txt', 'important notes'),
        file('empty.txt', '')
    ];

    // Record the original file fingerprints.
    const expected = await E.manifest(originals);

    // Create the backup archive.
    const archive = E.makeZip(originals);

    // Protect the archive using authenticated encryption.
    const encrypted = await E.encrypt(
        archive,
        PASSWORD
    );

    // Restore the encrypted archive.
    const decrypted = await E.decrypt(
        encrypted,
        PASSWORD
    );

    assert.deepEqual(decrypted, archive);

    // Validate every restored archive entry.
    const restored = await E.readZip(decrypted);

    assert.equal(restored.length, originals.length);

    assert.ok(
        restored.every(
            entry => entry.status === 'verified'
        )
    );

    // Compare restored files against the original manifest.
    const verification = await E.verifyManifest(
        expected,
        restored
    );

    assert.equal(verification.valid, true);

    assert.equal(
        verification.verified,
        originals.length
    );

    assert.equal(verification.missing, 0);
    assert.equal(verification.modified, 0);
    assert.equal(verification.unexpected, 0);
});