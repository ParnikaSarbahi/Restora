import test from 'node:test';
import assert from 'node:assert/strict';

import {
    getExtension,
    checkExtension,
    checkMime,
    inspectHeader,
    inspectFile,
    inspectFiles
} from '../inspector.mjs';

import {
    makeZip,
    LIMIT
} from '../engine.mjs';

const encoder = new TextEncoder();

const bytes = value => encoder.encode(value);

const file = (name, content, mime = '') => ({
    name,
    data: typeof content === 'string'
        ? bytes(content)
        : content,
    mime
});

const HELLO_HASH =
    '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824';

// ======================================================
// FILE EXTENSION DETECTION
// ======================================================

test('extracts a standard file extension', () => {
    assert.equal(getExtension('report.pdf'), 'pdf');
});

test('normalizes uppercase extensions', () => {
    assert.equal(getExtension('REPORT.PDF'), 'pdf');
});

test('extracts the final extension', () => {
    assert.equal(getExtension('backup.tar.gz'), 'gz');
});

test('handles nested file paths', () => {
    assert.equal(
        getExtension('documents/report.pdf'),
        'pdf'
    );
});

test('handles Windows file paths', () => {
    assert.equal(
        getExtension('documents\\report.pdf'),
        'pdf'
    );
});

test('handles filenames without extensions', () => {
    assert.equal(getExtension('README'), '');
});

test('handles hidden filenames', () => {
    assert.equal(getExtension('.gitignore'), '');
});

test('handles trailing dots', () => {
    assert.equal(getExtension('document.'), '');
});

test('handles invalid filename types', () => {
    assert.equal(getExtension(null), '');
    assert.equal(getExtension(undefined), '');
    assert.equal(getExtension(123), '');
});

// ======================================================
// EXTENSION MISMATCH DETECTION
// ======================================================

test('accepts a matching PDF extension', () => {
    const result = checkExtension('report.pdf', 'PDF');

    assert.equal(result.status, 'matches');
    assert.equal(result.mismatch, false);
    assert.equal(result.suggestedFilename, null);
});

test('detects incorrect file extensions', () => {
    const result = checkExtension('report.bin', 'PDF');

    assert.equal(result.status, 'mismatch');
    assert.equal(result.mismatch, true);
    assert.equal(result.suggestedFilename, 'report.pdf');
});

test('detects missing file extensions', () => {
    const result = checkExtension('report', 'PDF');

    assert.equal(result.status, 'missing');
    assert.equal(result.mismatch, true);
    assert.equal(result.suggestedFilename, 'report.pdf');
});

test('accepts alternative JPEG extensions', () => {
    for (const extension of ['jpg', 'jpeg', 'jpe']) {
        const result = checkExtension(
            `image.${extension}`,
            'JPEG'
        );

        assert.equal(result.mismatch, false);
    }
});

test('does not invent extensions for unknown formats', () => {
    const result = checkExtension('unknown.bin', 'Unknown');

    assert.equal(result.status, 'undetermined');
    assert.equal(result.mismatch, null);
    assert.equal(result.suggestedFilename, null);
});

// ======================================================
// MIME TYPE VALIDATION
// ======================================================

test('accepts a matching MIME type', () => {
    const result = checkMime('application/pdf', 'PDF');

    assert.equal(result.status, 'matches');
    assert.equal(result.mismatch, false);
});

test('detects MIME type mismatches', () => {
    const result = checkMime('image/png', 'PDF');

    assert.equal(result.status, 'mismatch');
    assert.equal(result.mismatch, true);
});

test('normalizes MIME type casing', () => {
    const result = checkMime('APPLICATION/PDF', 'PDF');

    assert.equal(result.mismatch, false);
});

test('ignores MIME type parameters', () => {
    const result = checkMime(
        'application/pdf; charset=utf-8',
        'PDF'
    );

    assert.equal(result.mismatch, false);
});

test('does not treat generic MIME types as mismatches', () => {
    const result = checkMime(
        'application/octet-stream',
        'PDF'
    );

    assert.equal(result.status, 'undetermined');
    assert.equal(result.mismatch, null);
});

test('handles missing MIME information', () => {
    const result = checkMime('', 'PDF');

    assert.equal(result.status, 'undetermined');
    assert.equal(result.mismatch, null);
});

// ======================================================
// BINARY HEADER INSPECTION
// ======================================================

test('header inspection produces hexadecimal and ASCII data', () => {
    const result = inspectHeader(bytes('hello'));

    assert.equal(result.inspectedBytes, 5);
    assert.equal(result.signature, '68656c6c6f');

    assert.deepEqual(result.rows, [
        {
            offset: '00000000',
            hexadecimal: '68 65 6c 6c 6f',
            ascii: 'hello'
        }
    ]);
});

test('header inspection replaces non-printable ASCII characters', () => {
    const result = inspectHeader(
        new Uint8Array([0, 10, 65, 255])
    );

    assert.equal(result.rows[0].ascii, '..A.');
});

test('header inspection divides bytes into sixteen-byte rows', () => {
    const result = inspectHeader(
        new Uint8Array(40)
    );

    assert.equal(result.rows.length, 3);
    assert.equal(result.rows[0].offset, '00000000');
    assert.equal(result.rows[1].offset, '00000010');
    assert.equal(result.rows[2].offset, '00000020');
});

test('header inspection uses a bounded default length', () => {
    const result = inspectHeader(
        new Uint8Array(1000)
    );

    assert.equal(result.inspectedBytes, 64);
    assert.equal(result.rows.length, 4);
});

test('header inspection supports empty files', () => {
    const result = inspectHeader(new Uint8Array());

    assert.equal(result.inspectedBytes, 0);
    assert.equal(result.signature, '');
    assert.deepEqual(result.rows, []);
});

test('header inspection rejects invalid lengths', () => {
    for (const length of [-1, 257, 1.5, NaN]) {
        assert.throws(() =>
            inspectHeader(bytes('hello'), length)
        );
    }
});

test('header inspection rejects invalid binary data', () => {
    assert.throws(
        () => inspectHeader('hello'),
        TypeError
    );
});

// ======================================================
// GENERAL FILE INSPECTION
// ======================================================

test('inspector returns correct file metadata', async () => {
    const result = await inspectFile(
        file('sample.txt', 'hello', 'text/plain')
    );

    assert.equal(result.name, 'sample.txt');
    assert.equal(result.size, 5);
    assert.equal(result.mime, 'text/plain');
    assert.equal(result.format, 'Possible text');
    assert.equal(result.sha256, HELLO_HASH);
    assert.equal(result.signature, '68656c6c6f');
});

test('inspector detects incorrectly named PDF files', async () => {
    const result = await inspectFile(
        file('document.bin', '%PDF-1.7')
    );

    assert.equal(result.format, 'PDF');
    assert.equal(result.extensionCheck.mismatch, true);

    assert.equal(
        result.extensionCheck.suggestedFilename,
        'document.pdf'
    );
});

test('inspector identifies unknown binary data', async () => {
    const result = await inspectFile(
        file(
            'unknown.bin',
            new Uint8Array([0, 255, 128, 0])
        )
    );

    assert.equal(result.format, 'Unknown');

    assert.equal(
        result.structure.status,
        'not-validated'
    );
});

test('inspector rejects malformed input', async () => {
    await assert.rejects(
        inspectFile(null),
        TypeError
    );

    await assert.rejects(
        inspectFile({
            name: 'sample.txt',
            data: 'invalid binary input'
        }),
        TypeError
    );
});

test('inspector enforces file size limits', async () => {
    await assert.rejects(
        inspectFile(
            file(
                'large.bin',
                new Uint8Array(LIMIT + 1)
            )
        ),
        /size limit/i
    );
});

test('inspection preserves original binary content', async () => {
    const original = bytes('original content');
    const snapshot = original.slice();

    await inspectFile(
        file('sample.txt', original)
    );

    assert.deepEqual(original, snapshot);
});

// ======================================================
// PDF STRUCTURAL DIAGNOSTICS
// ======================================================

test('PDF diagnostics recognize the version header', async () => {
    const result = await inspectFile(
        file('sample.pdf', '%PDF-1.7')
    );

    assert.equal(result.structure.details.version, '1.7');
    assert.equal(result.structure.details.headerPresent, true);
});

test('PDF diagnostics detect a missing EOF marker', async () => {
    const result = await inspectFile(
        file('sample.pdf', '%PDF-1.7\n')
    );

    assert.equal(result.structure.details.eofPresent, false);

    assert.equal(
        result.structure.status,
        'structural-issues-detected'
    );
});

test('PDF diagnostics detect missing startxref information', async () => {
    const result = await inspectFile(
        file('sample.pdf', '%PDF-1.7\n%%EOF')
    );

    assert.equal(
        result.structure.details.trailerPresent,
        false
    );
});

test('PDF diagnostics detect out-of-bounds offsets', async () => {
    const result = await inspectFile(
        file(
            'sample.pdf',
            '%PDF-1.7\nstartxref\n99999\n%%EOF'
        )
    );

    assert.equal(
        result.structure.details.xrefOffsetInBounds,
        false
    );

    assert.ok(
        result.structure.issues.some(
            issue => /outside the file/i.test(issue)
        )
    );
});

test('PDF diagnostics recognize a traditional xref target', async () => {
    const prefix = '%PDF-1.4\n';
    const xrefOffset = bytes(prefix).length;

    const content =
        prefix +
        'xref\n0 1\n' +
        '0000000000 65535 f \n' +
        'trailer\n<< /Size 1 >>\n' +
        `startxref\n${xrefOffset}\n%%EOF`;

    const result = await inspectFile(
        file('sample.pdf', content)
    );

    assert.equal(
        result.structure.details.xrefTarget,
        'traditional-xref'
    );

    assert.equal(
        result.structure.status,
        'basic-checks-passed'
    );
});

test('PDF diagnostics do not claim full document validation', async () => {
    const result = await inspectFile(
        file('sample.pdf', '%PDF-1.7')
    );

    assert.match(
        result.structure.note,
        /not fully validated/i
    );
});

// ======================================================
// PNG STRUCTURAL DIAGNOSTICS
// ======================================================

const PNG_SIGNATURE = new Uint8Array([
    0x89, 0x50, 0x4e, 0x47,
    0x0d, 0x0a, 0x1a, 0x0a
]);

test('PNG diagnostics identify missing required chunks', async () => {
    const result = await inspectFile(
        file('image.png', PNG_SIGNATURE)
    );

    assert.equal(result.format, 'PNG');
    assert.equal(result.structure.details.hasIHDR, false);
    assert.equal(result.structure.details.hasIDAT, false);
    assert.equal(result.structure.details.hasIEND, false);

    assert.equal(
        result.structure.status,
        'structural-issues-detected'
    );
});

test('PNG diagnostics report incomplete chunk boundaries', async () => {
    const data = new Uint8Array(20);

    data.set(PNG_SIGNATURE);

    const view = new DataView(data.buffer);

    view.setUint32(8, 100, false);

    data.set(bytes('IHDR'), 12);

    const result = await inspectFile(
        file('image.png', data)
    );

    assert.ok(
        result.structure.issues.some(
            issue => /file boundary/i.test(issue)
        )
    );
});

test('PNG diagnostics document validation limitations', async () => {
    const result = await inspectFile(
        file('image.png', PNG_SIGNATURE)
    );

    assert.match(
        result.structure.note,
        /checksums and pixel decoding are not verified/i
    );
});

// ======================================================
// JPEG STRUCTURAL DIAGNOSTICS
// ======================================================

test('JPEG diagnostics recognize boundary markers', async () => {
    const data = new Uint8Array([
        0xff, 0xd8, 0xff, 0xd9
    ]);

    const result = await inspectFile(
        file('image.jpg', data)
    );

    assert.equal(result.format, 'JPEG');
    assert.equal(result.structure.details.hasSOI, true);
    assert.equal(result.structure.details.hasEOI, true);

    assert.equal(
        result.structure.status,
        'basic-checks-passed'
    );
});

test('JPEG diagnostics detect a missing end marker', async () => {
    const data = new Uint8Array([
        0xff, 0xd8, 0xff, 0xe0
    ]);

    const result = await inspectFile(
        file('image.jpg', data)
    );

    assert.equal(result.structure.details.hasEOI, false);

    assert.equal(
        result.structure.status,
        'structural-issues-detected'
    );
});

// ======================================================
// ZIP ARCHIVE INSPECTION
// ======================================================

test('inspector verifies readable ZIP entries', async () => {
    const archive = makeZip([
        {
            name: 'sample.txt',
            data: bytes('hello')
        }
    ]);

    const result = await inspectFile(
        file('backup.zip', archive)
    );

    assert.equal(result.format, 'ZIP');

    assert.equal(
        result.structure.status,
        'archive-entries-verified'
    );

    assert.equal(
        result.structure.details.verifiedEntries,
        1
    );

    assert.equal(
        result.structure.details.failedEntries,
        0
    );
});

test('inspector reports incomplete ZIP archives', async () => {
    const archive = makeZip([
        {
            name: 'sample.txt',
            data: bytes('hello')
        }
    ]);

    const result = await inspectFile(
        file('backup.zip', archive.slice(0, -5))
    );

    assert.equal(
        result.structure.status,
        'archive-validation-failed'
    );

    assert.ok(result.structure.issues.length > 0);
});

// ======================================================
// OFFICE PACKAGE IDENTIFICATION
// ======================================================

function officeFixture(documentPath) {
    return makeZip([
        {
            name: '[Content_Types].xml',
            data: bytes('<Types/>')
        },
        {
            name: '_rels/.rels',
            data: bytes('<Relationships/>')
        },
        {
            name: documentPath,
            data: bytes('<Document/>')
        }
    ]);
}

test('recognizes a DOCX-like package structure', async () => {
    const result = await inspectFile(
        file(
            'document.docx',
            officeFixture('word/document.xml')
        )
    );

    assert.equal(result.format, 'DOCX');
    assert.equal(result.extensionCheck.mismatch, false);
});

test('recognizes an XLSX-like package structure', async () => {
    const result = await inspectFile(
        file(
            'workbook.xlsx',
            officeFixture('xl/workbook.xml')
        )
    );

    assert.equal(result.format, 'XLSX');
    assert.equal(result.extensionCheck.mismatch, false);
});

test('recognizes a PPTX-like package structure', async () => {
    const result = await inspectFile(
        file(
            'presentation.pptx',
            officeFixture('ppt/presentation.xml')
        )
    );

    assert.equal(result.format, 'PPTX');
    assert.equal(result.extensionCheck.mismatch, false);
});

test('identifies Office package structures independently of extensions', async () => {
    const result = await inspectFile(
        file(
            'unknown.bin',
            officeFixture('word/document.xml')
        )
    );

    assert.equal(result.format, 'DOCX');
    assert.equal(result.extensionCheck.mismatch, true);

    assert.equal(
        result.extensionCheck.suggestedFilename,
        'unknown.docx'
    );
});

test('does not identify incomplete Office package layouts as DOCX', async () => {
    const archive = makeZip([
        {
            name: 'word/document.xml',
            data: bytes('<Document/>')
        }
    ]);

    const result = await inspectFile(
        file('archive.zip', archive)
    );

    assert.equal(result.format, 'ZIP');
});

test('Office diagnostics document heuristic identification', async () => {
    const result = await inspectFile(
        file(
            'document.docx',
            officeFixture('word/document.xml')
        )
    );

    assert.match(
        result.structure.note,
        /inferred/i
    );

    assert.match(
        result.structure.note,
        /not fully validated/i
    );
});

// ======================================================
// ENCRYPTED BACKUP INSPECTION
// ======================================================

test('inspector detects incomplete RST1 backups', async () => {
    const result = await inspectFile(
        file('backup.rst', 'RST1')
    );

    assert.equal(
        result.format,
        'Restora encrypted backup'
    );

    assert.equal(
        result.structure.details.minimumLengthSatisfied,
        false
    );

    assert.equal(
        result.structure.details.authenticated,
        false
    );
});

test('inspector does not claim encrypted backup authentication', async () => {
    const data = new Uint8Array(48);

    data.set(bytes('RST1'));

    const result = await inspectFile(
        file('backup.rst', data)
    );

    assert.equal(
        result.structure.details.minimumLengthSatisfied,
        true
    );

    assert.equal(
        result.structure.details.authenticated,
        false
    );
});

// ======================================================
// MULTIPLE FILE INSPECTION
// ======================================================

test('multiple file inspection detects duplicate content', async () => {
    const result = await inspectFiles([
        file('original.txt', 'hello'),
        file('copy.txt', 'hello'),
        file('different.txt', 'different')
    ]);

    assert.equal(result.total, 3);
    assert.equal(result.unique, 2);
    assert.equal(result.duplicates, 1);

    assert.equal(result.entries[0].duplicate, false);
    assert.equal(result.entries[1].duplicate, true);

    assert.equal(
        result.entries[1].duplicateOf,
        'original.txt'
    );
});

test('multiple file inspection counts extension mismatches', async () => {
    const result = await inspectFiles([
        file('correct.pdf', '%PDF-1.7'),
        file('incorrect.bin', '%PDF-1.7')
    ]);

    assert.equal(result.extensionMismatches, 1);
});

test('multiple file inspection counts MIME mismatches', async () => {
    const result = await inspectFiles([
        file(
            'correct.pdf',
            '%PDF-1.7',
            'application/pdf'
        ),
        file(
            'incorrect.pdf',
            '%PDF-1.7',
            'image/png'
        )
    ]);

    assert.equal(result.mimeMismatches, 1);
});

test('multiple file inspection counts structural issues', async () => {
    const result = await inspectFiles([
        file('incomplete.pdf', '%PDF-1.7'),
        file('sample.txt', 'hello')
    ]);

    assert.equal(result.structuralIssues, 1);
});

test('multiple file inspection rejects empty selections', async () => {
    await assert.rejects(
        inspectFiles([]),
        /select at least one file/i
    );
});

// ======================================================
// DIAGNOSTIC RECOMMENDATIONS
// ======================================================

test('inspector recommends a corrected filename', async () => {
    const result = await inspectFile(
        file('report.bin', '%PDF-1.7')
    );

    assert.ok(
        result.recommendations.some(
            recommendation =>
                recommendation.includes('report.pdf')
        )
    );
});

test('inspector explains that renaming does not repair files', async () => {
    const result = await inspectFile(
        file('report.bin', '%PDF-1.7')
    );

    assert.ok(
        result.recommendations.some(
            recommendation =>
                /does not repair/i.test(recommendation)
        )
    );
});

test('inspector recommends preserving damaged originals', async () => {
    const result = await inspectFile(
        file('damaged.pdf', '%PDF-1.7')
    );

    assert.ok(
        result.recommendations.some(
            recommendation =>
                /preserve the original/i.test(recommendation)
        )
    );
});

test('inspector does not guarantee malware safety', async () => {
    const result = await inspectFiles([
        file('sample.txt', 'hello')
    ]);

    assert.match(
        result.note,
        /do not constitute malware detection/i
    );
});