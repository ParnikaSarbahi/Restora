import {
    identify,
    hash,
    hex,
    readZip,
    LIMIT
} from './engine.mjs';

// ======================================================
// FORMAT REGISTRY
// ======================================================

const FORMATS = Object.freeze({
    PDF: {
        extensions: ['pdf'],
        mime: ['application/pdf']
    },
    PNG: {
        extensions: ['png'],
        mime: ['image/png']
    },
    JPEG: {
        extensions: ['jpg', 'jpeg', 'jpe'],
        mime: ['image/jpeg']
    },
    GIF: {
        extensions: ['gif'],
        mime: ['image/gif']
    },
    BMP: {
        extensions: ['bmp'],
        mime: ['image/bmp', 'image/x-ms-bmp']
    },
    WebP: {
        extensions: ['webp'],
        mime: ['image/webp']
    },
    ZIP: {
        extensions: ['zip'],
        mime: [
            'application/zip',
            'application/x-zip-compressed'
        ]
    },
    DOCX: {
        extensions: ['docx'],
        mime: [
            'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
        ]
    },
    XLSX: {
        extensions: ['xlsx'],
        mime: [
            'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
        ]
    },
    PPTX: {
        extensions: ['pptx'],
        mime: [
            'application/vnd.openxmlformats-officedocument.presentationml.presentation'
        ]
    },
    GZIP: {
        extensions: ['gz', 'gzip', 'tgz'],
        mime: ['application/gzip', 'application/x-gzip']
    },
    '7-Zip': {
        extensions: ['7z'],
        mime: ['application/x-7z-compressed']
    },
    RAR: {
        extensions: ['rar'],
        mime: [
            'application/vnd.rar',
            'application/x-rar-compressed'
        ]
    },
    SQLite: {
        extensions: ['sqlite', 'sqlite3', 'db'],
        mime: [
            'application/vnd.sqlite3',
            'application/x-sqlite3'
        ]
    },
    'Restora encrypted backup': {
        extensions: ['rst'],
        mime: ['application/octet-stream']
    }
});

const GENERIC_MIME_TYPES = new Set([
    '',
    'application/octet-stream',
    'binary/octet-stream'
]);

const latinDecoder = new TextDecoder('latin1');

// ======================================================
// INPUT VALIDATION
// ======================================================

function validateInput(file) {
    if (
        !file ||
        typeof file.name !== 'string' ||
        file.name.length === 0 ||
        !(file.data instanceof Uint8Array)
    ) {
        throw new TypeError('Invalid inspection input.');
    }

    if (file.data.length > LIMIT) {
        throw new Error(
            'File exceeds the supported inspection size limit.'
        );
    }
}

// ======================================================
// FILE EXTENSION UTILITIES
// ======================================================

export function getExtension(filename) {
    if (typeof filename !== 'string') {
        return '';
    }

    const basename = filename
        .split(/[\\/]/)
        .pop();

    const position = basename.lastIndexOf('.');

    if (
        position <= 0 ||
        position === basename.length - 1
    ) {
        return '';
    }

    return basename
        .slice(position + 1)
        .toLowerCase();
}

function correctedFilename(filename, extension) {
    const basename = filename
        .split(/[\\/]/)
        .pop();

    const position = basename.lastIndexOf('.');

    const stem = position > 0
        ? basename.slice(0, position)
        : basename;

    return `${stem}.${extension}`;
}

// ======================================================
// EXTENSION AND MIME VALIDATION
// ======================================================

export function checkExtension(filename, format) {
    const extension = getExtension(filename);
    const specification = FORMATS[format];

    if (!specification) {
        return {
            extension,
            status: 'undetermined',
            mismatch: null,
            suggestedFilename: null
        };
    }

    const matches =
        specification.extensions.includes(extension);

    return {
        extension,

        status: !extension
            ? 'missing'
            : matches
                ? 'matches'
                : 'mismatch',

        mismatch: !matches,

        expectedExtensions:
            [...specification.extensions],

        suggestedFilename: matches
            ? null
            : correctedFilename(
                filename,
                specification.extensions[0]
            )
    };
}

export function checkMime(mime, format) {
    const declared = typeof mime === 'string'
        ? mime.toLowerCase().split(';')[0].trim()
        : '';

    const specification = FORMATS[format];

    if (
        !specification ||
        GENERIC_MIME_TYPES.has(declared)
    ) {
        return {
            declared,
            status: 'undetermined',
            mismatch: null
        };
    }

    const matches =
        specification.mime.includes(declared);

    return {
        declared,

        status: matches
            ? 'matches'
            : 'mismatch',

        mismatch: !matches,

        expectedMimeTypes:
            [...specification.mime]
    };
}

// ======================================================
// BINARY HEADER INSPECTION
// ======================================================

export function inspectHeader(data, length = 64) {
    if (!(data instanceof Uint8Array)) {
        throw new TypeError('Expected binary data.');
    }

    if (
        !Number.isSafeInteger(length) ||
        length < 0 ||
        length > 256
    ) {
        throw new Error('Invalid header inspection length.');
    }

    const header = data.slice(0, length);
    const rows = [];

    for (let offset = 0; offset < header.length; offset += 16) {
        const chunk = header.slice(offset, offset + 16);

        const hexadecimal = Array.from(
            chunk,
            value => value.toString(16).padStart(2, '0')
        ).join(' ');

        const ascii = Array.from(
            chunk,
            value => value >= 32 && value <= 126
                ? String.fromCharCode(value)
                : '.'
        ).join('');

        rows.push({
            offset: offset.toString(16).padStart(8, '0'),
            hexadecimal,
            ascii
        });
    }

    return {
        inspectedBytes: header.length,
        signature: hex(header.slice(0, 16)),
        rows
    };
}

// ======================================================
// PDF STRUCTURAL DIAGNOSTICS
// ======================================================

function inspectPDF(data) {
    const text = latinDecoder.decode(data);

    const headerMatch =
        /^%PDF-(\d+\.\d+)/.exec(text);

    const eofOffset = text.lastIndexOf('%%EOF');

    const trailerMatch =
        /startxref\s+(\d+)\s+%%EOF\s*$/.exec(text);

    const xrefOffset = trailerMatch
        ? Number(trailerMatch[1])
        : null;

    const xrefOffsetInBounds =
        Number.isSafeInteger(xrefOffset) &&
        xrefOffset >= 0 &&
        xrefOffset < data.length;

    let xrefTarget = 'unknown';

    if (xrefOffsetInBounds) {
        const target = text.slice(
            xrefOffset,
            xrefOffset + 64
        );

        if (/^xref(?:\s|$)/.test(target)) {
            xrefTarget = 'traditional-xref';

        } else if (/^\d+\s+\d+\s+obj\b/.test(target)) {
            xrefTarget = 'possible-indirect-object';
        }
    }

    const issues = [];

    if (!headerMatch) {
        issues.push('Recognizable PDF version header is missing.');
    }

    if (eofOffset < 0) {
        issues.push('PDF end-of-file marker is missing.');
    }

    if (!trailerMatch) {
        issues.push('Final startxref trailer is not recognized.');
    }

    if (trailerMatch && !xrefOffsetInBounds) {
        issues.push('Cross-reference offset is outside the file.');
    }

    if (
        xrefOffsetInBounds &&
        xrefTarget === 'unknown'
    ) {
        issues.push(
            'Cross-reference offset does not point to a recognized target.'
        );
    }

    return {
        status: issues.length
            ? 'structural-issues-detected'
            : 'basic-checks-passed',

        details: {
            version: headerMatch?.[1] ?? null,
            headerPresent: Boolean(headerMatch),
            eofPresent: eofOffset >= 0,
            eofOffset: eofOffset >= 0 ? eofOffset : null,
            trailerPresent: Boolean(trailerMatch),
            xrefOffset,
            xrefOffsetInBounds,
            xrefTarget
        },

        issues,

        note:
            'These are preliminary PDF structure checks. Page readability, object integrity and cross-reference streams are not fully validated.'
    };
}

// ======================================================
// PNG STRUCTURAL DIAGNOSTICS
// ======================================================

function inspectPNG(data) {
    const issues = [];

    let width = null;
    let height = null;
    let chunks = 0;
    let hasIHDR = false;
    let hasIDAT = false;
    let hasIEND = false;

    const view = new DataView(
        data.buffer,
        data.byteOffset,
        data.byteLength
    );

    let offset = 8;

    while (offset + 12 <= data.length) {
        const length = view.getUint32(offset, false);

        const type = latinDecoder.decode(
            data.slice(offset + 4, offset + 8)
        );

        const end = offset + 12 + length;

        if (end > data.length) {
            issues.push('A PNG chunk exceeds the file boundary.');
            break;
        }

        chunks++;

        if (chunks === 1 && type !== 'IHDR') {
            issues.push('The first PNG chunk is not IHDR.');
        }

        if (type === 'IHDR') {
            if (hasIHDR) {
                issues.push('Multiple IHDR chunks detected.');
            }

            hasIHDR = true;

            if (length !== 13) {
                issues.push('Invalid IHDR chunk length.');
            } else {
                width = view.getUint32(offset + 8, false);
                height = view.getUint32(offset + 12, false);

                if (width === 0 || height === 0) {
                    issues.push('Invalid PNG image dimensions.');
                }
            }
        }

        if (type === 'IDAT') {
            hasIDAT = true;
        }

        if (type === 'IEND') {
            hasIEND = true;

            if (length !== 0) {
                issues.push('Invalid IEND chunk length.');
            }

            if (end !== data.length) {
                issues.push('Additional bytes follow the IEND chunk.');
            }

            break;
        }

        offset = end;
    }

    if (!hasIHDR) {
        issues.push('IHDR chunk is missing.');
    }

    if (!hasIDAT) {
        issues.push('IDAT image data is missing.');
    }

    if (!hasIEND) {
        issues.push('IEND termination chunk is missing.');
    }

    return {
        status: issues.length
            ? 'structural-issues-detected'
            : 'basic-checks-passed',

        details: {
            width,
            height,
            chunks,
            hasIHDR,
            hasIDAT,
            hasIEND
        },

        issues,

        note:
            'PNG chunk boundaries and required chunks are inspected. Chunk checksums and pixel decoding are not verified.'
    };
}

// ======================================================
// JPEG STRUCTURAL DIAGNOSTICS
// ======================================================

function inspectJPEG(data) {
    const issues = [];

    const hasSOI =
        data.length >= 2 &&
        data[0] === 0xff &&
        data[1] === 0xd8;

    const hasEOI =
        data.length >= 2 &&
        data[data.length - 2] === 0xff &&
        data[data.length - 1] === 0xd9;

    if (!hasSOI) {
        issues.push('JPEG start-of-image marker is missing.');
    }

    if (!hasEOI) {
        issues.push(
            'JPEG end-of-image marker is missing or not at the file boundary.'
        );
    }

    return {
        status: issues.length
            ? 'structural-issues-detected'
            : 'basic-checks-passed',

        details: {
            hasSOI,
            hasEOI
        },

        issues,

        note:
            'Only JPEG boundary markers are checked. Image segments and pixel readability are not fully validated.'
    };
}

// ======================================================
// OFFICE DOCUMENT IDENTIFICATION
// ======================================================

function identifyOfficePackage(rows) {
    const names = new Set(
        rows
            .filter(row => row.status === 'verified')
            .map(row => row.name)
    );

    if (
        !names.has('[Content_Types].xml') ||
        !names.has('_rels/.rels')
    ) {
        return 'ZIP';
    }

    const candidates = [];

    if (names.has('word/document.xml')) {
        candidates.push('DOCX');
    }

    if (names.has('xl/workbook.xml')) {
        candidates.push('XLSX');
    }

    if (names.has('ppt/presentation.xml')) {
        candidates.push('PPTX');
    }

    return candidates.length === 1
        ? candidates[0]
        : 'ZIP';
}

// ======================================================
// ZIP AND OFFICE PACKAGE DIAGNOSTICS
// ======================================================

async function inspectArchive(data) {
    try {
        const rows = await readZip(data);

        const verified = rows.filter(
            row => row.status === 'verified'
        );

        const failed = rows.filter(
            row => row.status !== 'verified'
        );

        const format = identifyOfficePackage(rows);

        return {
            format,

            structure: {
                status: failed.length
                    ? 'archive-entry-issues-detected'
                    : 'archive-entries-verified',

                details: {
                    totalEntries: rows.length,
                    verifiedEntries: verified.length,
                    failedEntries: failed.length,

                    possibleOfficePackage:
                        format !== 'ZIP'
                },

                issues: failed.map(row => ({
                    name: row.name,
                    reason: row.reason
                })),

                note: format === 'ZIP'
                    ? 'Supported archive entries were checked using size and checksum verification.'
                    : 'Office format is inferred from verified internal package paths. XML contents, relationships and document readability are not fully validated.'
            }
        };

    } catch (error) {
        return {
            format: 'ZIP',

            structure: {
                status: 'archive-validation-failed',

                details: {},

                issues: [
                    error instanceof Error
                        ? error.message
                        : 'Archive inspection failed.'
                ],

                note:
                    'The archive may be damaged or use an unsupported ZIP structure.'
            }
        };
    }
}

// ======================================================
// ENCRYPTED BACKUP DIAGNOSTICS
// ======================================================

function inspectEncryptedBackup(data) {
    const validLength = data.length >= 48;

    return {
        status: validLength
            ? 'basic-checks-passed'
            : 'structural-issues-detected',

        details: {
            version: 'RST1',
            minimumLengthSatisfied: validLength,
            authenticated: false
        },

        issues: validLength
            ? []
            : ['Encrypted backup is shorter than the minimum format length.'],

        note:
            'The encrypted backup cannot be authenticated without the correct password.'
    };
}

// ======================================================
// STRUCTURAL INSPECTION ROUTER
// ======================================================

async function inspectStructure(data, format) {
    switch (format) {
        case 'PDF':
            return {
                format,
                structure: inspectPDF(data)
            };

        case 'PNG':
            return {
                format,
                structure: inspectPNG(data)
            };

        case 'JPEG':
            return {
                format,
                structure: inspectJPEG(data)
            };

        case 'ZIP':
            return inspectArchive(data);

        case 'Restora encrypted backup':
            return {
                format,
                structure: inspectEncryptedBackup(data)
            };

        default:
            return {
                format,

                structure: {
                    status: 'not-validated',
                    details: {},
                    issues: [],

                    note:
                        'Full structural validation is not implemented for this format.'
                }
            };
    }
}

// ======================================================
// DIAGNOSTIC RECOMMENDATIONS
// ======================================================

function buildRecommendations(result) {
    const recommendations = [];

    if (result.format === 'Unknown') {
        recommendations.push(
            'The file format could not be identified reliably.'
        );
    }

    if (result.extensionCheck.mismatch === true) {
        recommendations.push(
            `The detected format does not match the filename extension. Suggested filename: ${result.extensionCheck.suggestedFilename}.`
        );

        recommendations.push(
            'Renaming a file changes its extension only; it does not repair damaged content.'
        );
    }

    if (result.mimeCheck.mismatch === true) {
        recommendations.push(
            'The declared MIME type differs from the detected format. Treat the declared type as untrusted metadata.'
        );
    }

    if (result.structure.issues.length > 0) {
        recommendations.push(
            'Structural issues were detected. Preserve the original file before attempting recovery.'
        );

        if (
            result.format === 'ZIP' ||
            result.format === 'PDF'
        ) {
            recommendations.push(
                'Use File Recovery to attempt the supported recovery operation.'
            );
        }
    }

    if (
        result.format === 'Restora encrypted backup'
    ) {
        recommendations.push(
            'Use Restore Backup with the correct password to authenticate and restore this backup.'
        );
    }

    if (recommendations.length === 0) {
        recommendations.push(
            'No issues were detected by the implemented checks. This does not guarantee complete validity or safety.'
        );
    }

    return recommendations;
}

// ======================================================
// MAIN FILE INSPECTION
// ======================================================

export async function inspectFile(file) {
    validateInput(file);

    const initialFormat = identify(file.data);

    const {
        format,
        structure
    } = await inspectStructure(
        file.data,
        initialFormat
    );

    const result = {
        name: file.name,

        size: file.data.length,

        mime: file.mime || 'Not provided',

        format,

        signature: hex(file.data.slice(0, 16)),

        sha256: await hash(file.data),

        extensionCheck:
            checkExtension(file.name, format),

        mimeCheck:
            checkMime(file.mime, format),

        header:
            inspectHeader(file.data),

        structure
    };

    return {
        ...result,

        recommendations:
            buildRecommendations(result)
    };
}

// ======================================================
// MULTIPLE FILE INSPECTION
// ======================================================

export async function inspectFiles(files) {
    if (!Array.isArray(files) || files.length === 0) {
        throw new Error('Select at least one file.');
    }

    const entries = [];
    const seen = new Map();

    for (const file of files) {
        const result = await inspectFile(file);

        const duplicateOf =
            seen.get(result.sha256) ?? null;

        entries.push({
            ...result,
            duplicate: duplicateOf !== null,
            duplicateOf
        });

        if (!seen.has(result.sha256)) {
            seen.set(result.sha256, result.name);
        }
    }

    return {
        total: entries.length,

        unique: seen.size,

        duplicates:
            entries.length - seen.size,

        extensionMismatches:
            entries.filter(
                entry => entry.extensionCheck.mismatch === true
            ).length,

        mimeMismatches:
            entries.filter(
                entry => entry.mimeCheck.mismatch === true
            ).length,

        structuralIssues:
            entries.filter(
                entry => entry.structure.issues.length > 0
            ).length,

        entries,

        note:
            'Inspection results describe implemented format and structure checks. They do not constitute malware detection or comprehensive file validation.'
    };
}