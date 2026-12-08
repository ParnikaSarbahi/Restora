export const LIMIT = 10 * 1024 * 1024;
export const EXPANDED = 50 * 1024 * 1024;
export const MAX_ENTRIES = 500;
export const ENCRYPTED_LIMIT = LIMIT + 48;

const enc = new TextEncoder();
const dec = new TextDecoder();

// ======================================================
// BINARY UTILITIES
// ======================================================

function assertBinary(data) {
    if (!(data instanceof Uint8Array)) {
        throw new TypeError('Expected binary data');
    }
}

const view = data =>
    new DataView(
        data.buffer,
        data.byteOffset,
        data.byteLength
    );

function join(parts) {
    const result = new Uint8Array(
        parts.reduce((total, part) => total + part.length, 0)
    );

    let offset = 0;

    for (const part of parts) {
        result.set(part, offset);
        offset += part.length;
    }

    return result;
}

export function hex(data) {
    assertBinary(data);

    return Array.from(
        data,
        value => value.toString(16).padStart(2, '0')
    ).join('');
}

// ======================================================
// HASHING
// ======================================================

export async function hash(data) {
    assertBinary(data);

    const digest = await crypto.subtle.digest(
        'SHA-256',
        data
    );

    return hex(new Uint8Array(digest));
}

// ======================================================
// FILE IDENTIFICATION
// ======================================================

export function identify(data) {
    assertBinary(data);

    const signature = hex(data.slice(0, 16));
    const header = dec.decode(data.slice(0, 1024));

    if (header.startsWith('%PDF-')) {
        return 'PDF';
    }

    if (signature.startsWith('89504e470d0a1a0a')) {
        return 'PNG';
    }

    if (signature.startsWith('ffd8ff')) {
        return 'JPEG';
    }

    if (
        signature.startsWith('504b0304') ||
        signature.startsWith('504b0506')
    ) {
        return 'ZIP';
    }

    if (
        header.startsWith('GIF87a') ||
        header.startsWith('GIF89a')
    ) {
        return 'GIF';
    }

    if (signature.startsWith('424d')) {
        return 'BMP';
    }

    if (
        header.startsWith('RIFF') &&
        header.slice(8, 12) === 'WEBP'
    ) {
        return 'WebP';
    }

    if (signature.startsWith('1f8b')) {
        return 'GZIP';
    }

    if (signature.startsWith('377abcaf271c')) {
        return '7-Zip';
    }

    if (signature.startsWith('526172211a07')) {
        return 'RAR';
    }

    if (
        signature.startsWith(
            '53514c69746520666f726d6174203300'
        )
    ) {
        return 'SQLite';
    }

    if (header.startsWith('RST1')) {
        return 'Restora encrypted backup';
    }

    if (
        data.length > 0 &&
        !data.includes(0) &&
        !dec.decode(data).includes('\ufffd')
    ) {
        return 'Possible text';
    }

    return 'Unknown';
}

// ======================================================
// PATH VALIDATION
// ======================================================

export function safePath(path) {
    if (
        typeof path !== 'string' ||
        path.length === 0 ||
        path.startsWith('/') ||
        path.includes('\\') ||
        /[<>:"|?*]/.test(path) ||
        /[\x00-\x1f\x7f]/.test(path) ||
        enc.encode(path).length > 1024
    ) {
        return false;
    }

    const segments = path.split('/');

    return segments.every(segment => {
        if (
            !segment ||
            segment === '.' ||
            segment === '..' ||
            /[. ]$/.test(segment)
        ) {
            return false;
        }

        const reserved =
            /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;

        return !reserved.test(segment);
    });
}

// ======================================================
// CRC32 CHECKSUM
// ======================================================

const CRC_TABLE = new Uint32Array(256);

for (let i = 0; i < CRC_TABLE.length; i++) {
    let value = i;

    for (let bit = 0; bit < 8; bit++) {
        value =
            (value >>> 1) ^
            ((value & 1) ? 0xedb88320 : 0);
    }

    CRC_TABLE[i] = value >>> 0;
}

export function crc32(data) {
    assertBinary(data);

    let crc = 0xffffffff;

    for (const byte of data) {
        crc =
            (crc >>> 8) ^
            CRC_TABLE[(crc ^ byte) & 0xff];
    }

    return (crc ^ 0xffffffff) >>> 0;
}

// ======================================================
// ZIP ARCHIVE CREATION
// ======================================================

export function makeZip(entries) {
    if (
        !Array.isArray(entries) ||
        entries.length > MAX_ENTRIES
    ) {
        throw new Error('Too many or invalid entries');
    }

    const localParts = [];
    const centralParts = [];
    const seen = new Set();

    let offset = 0;
    let totalSize = 0;
    let directorySize = 0;

    for (const entry of entries) {
        if (!entry || typeof entry !== 'object') {
            throw new Error('Invalid file entry');
        }

        const { name, data } = entry;

        if (!safePath(name) || seen.has(name)) {
            throw new Error('Unsafe or duplicate path');
        }

        if (!(data instanceof Uint8Array)) {
            throw new Error('Invalid file data');
        }

        seen.add(name);

        totalSize += data.length;

        if (totalSize > EXPANDED) {
            throw new Error('Size limit');
        }

        const filename = enc.encode(name);
        const checksum = crc32(data);

        const localHeader = new Uint8Array(30);
        const localView = view(localHeader);

        localView.setUint32(0, 0x04034b50, true);
        localView.setUint16(4, 20, true);
        localView.setUint16(6, 2048, true);
        localView.setUint16(8, 0, true);
        localView.setUint32(14, checksum, true);
        localView.setUint32(18, data.length, true);
        localView.setUint32(22, data.length, true);
        localView.setUint16(26, filename.length, true);

        localParts.push(
            localHeader,
            filename,
            data
        );

        const centralHeader = new Uint8Array(46);
        const centralView = view(centralHeader);

        centralView.setUint32(0, 0x02014b50, true);
        centralView.setUint16(4, 20, true);
        centralView.setUint16(6, 20, true);
        centralView.setUint16(8, 2048, true);
        centralView.setUint16(10, 0, true);
        centralView.setUint32(16, checksum, true);
        centralView.setUint32(20, data.length, true);
        centralView.setUint32(24, data.length, true);
        centralView.setUint16(28, filename.length, true);
        centralView.setUint32(42, offset, true);

        centralParts.push(
            centralHeader,
            filename
        );

        offset +=
            localHeader.length +
            filename.length +
            data.length;

        directorySize +=
            centralHeader.length +
            filename.length;

        if (offset + directorySize + 22 > LIMIT) {
            throw new Error(
                'Generated ZIP exceeds the 10 MiB archive limit'
            );
        }
    }

    const directory = join(centralParts);

    const end = new Uint8Array(22);
    const endView = view(end);

    endView.setUint32(0, 0x06054b50, true);
    endView.setUint16(8, entries.length, true);
    endView.setUint16(10, entries.length, true);
    endView.setUint32(12, directory.length, true);
    endView.setUint32(16, offset, true);

    return join([
        ...localParts,
        directory,
        end
    ]);
}

// ======================================================
// CONTROLLED DECOMPRESSION
// ======================================================

async function inflate(data, maxSize) {
    assertBinary(data);

    if (
        !Number.isSafeInteger(maxSize) ||
        maxSize < 0 ||
        maxSize > EXPANDED
    ) {
        throw new Error('Invalid expansion limit');
    }

    if (typeof DecompressionStream === 'undefined') {
        throw new Error(
            'Decompression is unsupported in this environment'
        );
    }

    const reader = new Blob([data])
        .stream()
        .pipeThrough(
            new DecompressionStream('deflate-raw')
        )
        .getReader();

    const parts = [];
    let totalSize = 0;

    try {
        while (true) {
            const { done, value } = await reader.read();

            if (done) {
                break;
            }

            totalSize += value.length;

            if (totalSize > maxSize) {
                throw new Error('Expansion limit');
            }

            parts.push(value);
        }

        return join(parts);

    } finally {
        try {
            await reader.cancel();
        } catch {
            // Preserve the original processing error.
        }

        reader.releaseLock();
    }
}

// ======================================================
// ZIP INSPECTION AND RECOVERY
// ======================================================

export async function readZip(data) {
    assertBinary(data);

    if (data.length > LIMIT) {
        throw new Error('Input limit');
    }

    if (data.length < 22) {
        throw new Error('Invalid ZIP archive');
    }

    const binary = view(data);

    const u16 = offset =>
        binary.getUint16(offset, true);

    const u32 = offset =>
        binary.getUint32(offset, true);

    let endOffset = -1;

    const searchStart = Math.max(
        0,
        data.length - 65557
    );

    for (
        let i = data.length - 22;
        i >= searchStart;
        i--
    ) {
        if (
            u32(i) === 0x06054b50 &&
            i + 22 + u16(i + 20) === data.length
        ) {
            endOffset = i;
            break;
        }
    }

    if (endOffset < 0) {
        throw new Error('ZIP directory unavailable');
    }

    const count = u16(endOffset + 10);
    const directoryStart = u32(endOffset + 16);
    const directorySize = u32(endOffset + 12);

    if (
        u16(endOffset + 4) !== 0 ||
        u16(endOffset + 6) !== 0 ||
        u16(endOffset + 8) !== count ||
        count > MAX_ENTRIES ||
        directoryStart + directorySize !== endOffset
    ) {
        throw new Error('Unsupported ZIP layout');
    }

    const rows = [];
    const seen = new Set();

    let position = directoryStart;
    let expandedSize = 0;

    for (let i = 0; i < count; i++) {
        if (
            position + 46 > endOffset ||
            u32(position) !== 0x02014b50
        ) {
            throw new Error('Invalid directory');
        }

        const flags = u16(position + 8);
        const method = u16(position + 10);
        const checksum = u32(position + 16);
        const compressedSize = u32(position + 20);
        const originalSize = u32(position + 24);

        const nameLength = u16(position + 28);
        const extraLength = u16(position + 30);
        const commentLength = u16(position + 32);
        const diskNumber = u16(position + 34);

        const localOffset = u32(position + 42);

        const entryEnd =
            position +
            46 +
            nameLength +
            extraLength +
            commentLength;

        if (entryEnd > endOffset) {
            throw new Error('Invalid entry');
        }

        const name = dec.decode(
            data.slice(
                position + 46,
                position + 46 + nameLength
            )
        );

        position = entryEnd;

        expandedSize += originalSize;

        if (expandedSize > EXPANDED) {
            throw new Error('Expanded size limit');
        }

        if (
            name.endsWith('/') &&
            safePath(name.slice(0, -1)) &&
            originalSize === 0 &&
            compressedSize === 0
        ) {
            continue;
        }

        const row = {
            name,
            status: 'failed'
        };

        rows.push(row);

        try {
            if (!safePath(name) || seen.has(name)) {
                throw new Error(
                    'Unsafe or duplicate path'
                );
            }

            seen.add(name);

            if (diskNumber !== 0) {
                throw new Error(
                    'Multi-disk ZIP entry unsupported'
                );
            }

            if (flags & 1) {
                throw new Error(
                    'Encrypted entry unsupported'
                );
            }

            if (method !== 0 && method !== 8) {
                throw new Error(
                    'Unsupported compression method'
                );
            }

            if (
                localOffset + 30 > directoryStart ||
                u32(localOffset) !== 0x04034b50
            ) {
                throw new Error('Invalid local header');
            }

            const localNameLength =
                u16(localOffset + 26);

            const localExtraLength =
                u16(localOffset + 28);

            const contentStart =
                localOffset +
                30 +
                localNameLength +
                localExtraLength;

            if (
                contentStart > directoryStart ||
                contentStart + compressedSize >
                    directoryStart
            ) {
                throw new Error('Invalid entry boundaries');
            }

            const localName = dec.decode(
                data.slice(
                    localOffset + 30,
                    localOffset + 30 + localNameLength
                )
            );

            if (
                u16(localOffset + 8) !== method ||
                u16(localOffset + 6) !== flags ||
                localName !== name
            ) {
                throw new Error('Header mismatch');
            }

            // When bit 3 is unset, the local header
            // must contain matching integrity metadata.
            if ((flags & 8) === 0) {
                if (
                    u32(localOffset + 14) !== checksum ||
                    u32(localOffset + 18) !== compressedSize ||
                    u32(localOffset + 22) !== originalSize
                ) {
                    throw new Error(
                        'Local header integrity metadata mismatch'
                    );
                }
            }

            if (
                method === 0 &&
                compressedSize !== originalSize
            ) {
                throw new Error(
                    'Stored entry size mismatch'
                );
            }

            const raw = data.slice(
                contentStart,
                contentStart + compressedSize
            );

            let content;

            if (method === 0) {
                content = raw;
            } else {
                content = await inflate(
                    raw,
                    originalSize
                );
            }

            if (content.length !== originalSize) {
                throw new Error(
                    'Uncompressed size mismatch'
                );
            }

            if (crc32(content) !== checksum) {
                throw new Error(
                    'Integrity failure: CRC32 mismatch'
                );
            }

            const sha256 = await hash(content);

            Object.assign(row, {
                status: 'verified',
                data: content,
                size: content.length,
                sha256
            });

        } catch (error) {
            row.reason =
                error instanceof Error
                    ? error.message
                    : 'Entry processing failed';
        }
    }

    if (position !== endOffset) {
        throw new Error('Directory size mismatch');
    }

    return rows;
}

// ======================================================
// BACKUP MANIFEST GENERATION
// ======================================================

export async function manifest(entries) {
    if (
        !Array.isArray(entries) ||
        entries.length > MAX_ENTRIES
    ) {
        throw new Error('Invalid manifest input');
    }

    const seen = new Set();
    let totalSize = 0;

    for (const entry of entries) {
        if (
            !entry ||
            !safePath(entry.name) ||
            !(entry.data instanceof Uint8Array) ||
            seen.has(entry.name)
        ) {
            throw new Error(
                'Invalid or duplicate file entry'
            );
        }

        seen.add(entry.name);

        totalSize += entry.data.length;

        if (totalSize > EXPANDED) {
            throw new Error(
                'Manifest size limit exceeded'
            );
        }
    }

    const result = await Promise.all(
        entries.map(async entry => ({
            name: entry.name,
            size: entry.data.length,
            sha256: await hash(entry.data)
        }))
    );

    return validateManifest(result);
}

// ======================================================
// MANIFEST VALIDATION
// ======================================================

export function validateManifest(entries) {
    if (
        !Array.isArray(entries) ||
        entries.length > MAX_ENTRIES
    ) {
        throw new Error('Invalid manifest structure');
    }

    const seen = new Set();
    let totalSize = 0;

    for (const entry of entries) {
        if (
            !entry ||
            typeof entry.name !== 'string' ||
            !safePath(entry.name) ||
            !Number.isSafeInteger(entry.size) ||
            entry.size < 0 ||
            entry.size > EXPANDED ||
            typeof entry.sha256 !== 'string' ||
            !/^[a-f0-9]{64}$/.test(entry.sha256)
        ) {
            throw new Error('Invalid manifest entry');
        }

        if (seen.has(entry.name)) {
            throw new Error('Duplicate manifest path');
        }

        seen.add(entry.name);

        totalSize += entry.size;

        if (totalSize > EXPANDED) {
            throw new Error(
                'Manifest size limit exceeded'
            );
        }
    }

    return entries;
}

// ======================================================
// BACKUP INTEGRITY VERIFICATION
// ======================================================

export async function verifyManifest(expected, entries) {
    validateManifest(expected);

    const actual = await manifest(entries);

    const actualMap = new Map(
        actual.map(entry => [
            entry.name,
            entry
        ])
    );

    const expectedMap = new Map(
        expected.map(entry => [
            entry.name,
            entry
        ])
    );

    const results = [];

    const summary = {
        verified: 0,
        missing: 0,
        modified: 0,
        unexpected: 0
    };

    for (const entry of expected) {
        const found = actualMap.get(entry.name);

        let status;

        if (!found) {
            status = 'missing';

        } else if (
            found.sha256 === entry.sha256 &&
            found.size === entry.size
        ) {
            status = 'verified';

        } else {
            status = 'modified';
        }

        summary[status]++;

        results.push({
            name: entry.name,
            status
        });
    }

    for (const entry of actual) {
        if (!expectedMap.has(entry.name)) {
            summary.unexpected++;

            results.push({
                name: entry.name,
                status: 'unexpected'
            });
        }
    }

    return {
        valid:
            summary.missing === 0 &&
            summary.modified === 0 &&
            summary.unexpected === 0,

        expected: expected.length,

        verified: summary.verified,
        missing: summary.missing,
        modified: summary.modified,
        unexpected: summary.unexpected,

        results
    };
}

// ======================================================
// BACKUP COMPARISON
// ======================================================

function validateComparisonEntries(entries) {
    if (
        !Array.isArray(entries) ||
        entries.length > MAX_ENTRIES
    ) {
        throw new Error('Invalid comparison input');
    }

    const seen = new Set();

    for (const entry of entries) {
        if (
            !entry ||
            !safePath(entry.name) ||
            typeof entry.sha256 !== 'string' ||
            seen.has(entry.name)
        ) {
            throw new Error(
                'Invalid or duplicate comparison entry'
            );
        }

        seen.add(entry.name);
    }
}

export function compare(a, b) {
    validateComparisonEntries(a);
    validateComparisonEntries(b);

    const older = new Map(
        a.map(entry => [
            entry.name,
            entry
        ])
    );

    const newer = new Map(
        b.map(entry => [
            entry.name,
            entry
        ])
    );

    const names = [
        ...new Set([
            ...older.keys(),
            ...newer.keys()
        ])
    ].sort();

    return names.map(name => {
        const oldFile = older.get(name);
        const newFile = newer.get(name);

        let status;

        if (!oldFile) {
            status = 'added';

        } else if (!newFile) {
            status = 'missing';

        } else if (
            oldFile.sha256 === newFile.sha256
        ) {
            status = 'unchanged';

        } else {
            status = 'modified';
        }

        return {
            name,
            status,
            oldHash: oldFile?.sha256 ?? null,
            newHash: newFile?.sha256 ?? null
        };
    });
}

// ======================================================
// PDF BOUNDARY RECOVERY
// ======================================================

export function pdfCandidate(data) {
    assertBinary(data);

    if (data.length > LIMIT) {
        throw new Error('Input limit');
    }

    const text = new TextDecoder('latin1').decode(data);

    const start = text.indexOf('%PDF-');
    const end = text.lastIndexOf('%%EOF');

    if (start < 0 || end < start) {
        throw new Error(
            'No complete PDF boundary found'
        );
    }

    const candidate = data.slice(start, end + 5);

    const candidateText = text.slice(
        start,
        end + 5
    );

    if (
        !/startxref\s+\d+\s+%%EOF\s*$/.test(
            candidateText
        )
    ) {
        throw new Error(
            'PDF trailer not recognized'
        );
    }

    return {
        data: candidate,

        removed:
            data.length - candidate.length,

        note:
            'Boundary extraction only; page readability ' +
            'and internal offsets are not verified.'
    };
}

// ======================================================
// ENCRYPTED BACKUP FORMAT
// ======================================================

const MAGIC = enc.encode('RST1');

const SALT_LENGTH = 16;
const IV_LENGTH = 12;
const HEADER_LENGTH = 32;
const TAG_LENGTH = 16;
const PBKDF2_ITERATIONS = 600000;

// ======================================================
// CRYPTOGRAPHIC KEY DERIVATION
// ======================================================

async function deriveKey(password, salt) {
    if (
        typeof password !== 'string' ||
        password.length === 0
    ) {
        throw new Error('Password required');
    }

    const passwordBytes = enc.encode(password);

    try {
        const baseKey = await crypto.subtle.importKey(
            'raw',
            passwordBytes,
            'PBKDF2',
            false,
            ['deriveKey']
        );

        return await crypto.subtle.deriveKey(
            {
                name: 'PBKDF2',
                salt,
                iterations: PBKDF2_ITERATIONS,
                hash: 'SHA-256'
            },

            baseKey,

            {
                name: 'AES-GCM',
                length: 256
            },

            false,

            ['encrypt', 'decrypt']
        );

    } finally {
        passwordBytes.fill(0);
    }
}

// ======================================================
// AES-256-GCM ENCRYPTION
// ======================================================

export async function encrypt(data, password) {
    if (!(data instanceof Uint8Array)) {
        throw new Error('Invalid backup data');
    }

    if (data.length > LIMIT) {
        throw new Error(
            'Backup exceeds the size limit'
        );
    }

    if (
        typeof password !== 'string' ||
        password.length === 0
    ) {
        throw new Error('Password required');
    }

    const salt = crypto.getRandomValues(
        new Uint8Array(SALT_LENGTH)
    );

    const iv = crypto.getRandomValues(
        new Uint8Array(IV_LENGTH)
    );

    const header = join([
        MAGIC,
        salt,
        iv
    ]);

    const encryptionKey = await deriveKey(
        password,
        salt
    );

    const ciphertext = await crypto.subtle.encrypt(
        {
            name: 'AES-GCM',
            iv,
            additionalData: header,
            tagLength: 128
        },

        encryptionKey,

        data
    );

    return join([
        header,
        new Uint8Array(ciphertext)
    ]);
}

// ======================================================
// AES-256-GCM DECRYPTION
// ======================================================

export async function decrypt(data, password) {
    if (!(data instanceof Uint8Array)) {
        throw new Error('Invalid encrypted backup');
    }

    if (data.length > ENCRYPTED_LIMIT) {
        throw new Error(
            'Encrypted backup exceeds the size limit'
        );
    }

    if (
        data.length < HEADER_LENGTH + TAG_LENGTH ||
        dec.decode(data.slice(0, 4)) !== 'RST1'
    ) {
        throw new Error(
            'Unsupported encrypted format'
        );
    }

    if (
        typeof password !== 'string' ||
        password.length === 0
    ) {
        throw new Error('Password required');
    }

    const salt = data.slice(
        4,
        4 + SALT_LENGTH
    );

    const iv = data.slice(
        4 + SALT_LENGTH,
        HEADER_LENGTH
    );

    const header = data.slice(
        0,
        HEADER_LENGTH
    );

    const ciphertext = data.slice(
        HEADER_LENGTH
    );

    try {
        const decryptionKey = await deriveKey(
            password,
            salt
        );

        const plaintext = await crypto.subtle.decrypt(
            {
                name: 'AES-GCM',
                iv,
                additionalData: header,
                tagLength: 128
            },

            decryptionKey,

            ciphertext
        );

        return new Uint8Array(plaintext);

    } catch {
        throw new Error(
            'Incorrect password or modified backup'
        );
    }
}