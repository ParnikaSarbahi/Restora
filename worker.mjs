import * as E from './engine.mjs';
import { inspectFiles as inspectAdvanced } from './inspector.mjs';

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

const MANIFEST_NAME = 'RESTORA-MANIFEST.json';
const MIN_PASSWORD_LENGTH = 12;
const MAX_MANIFEST_SIZE = 1024 * 1024;

const SUPPORTED_MODES = new Set([
    'inspect',
    'recover',
    'verify',
    'compare',
    'encrypt',
    'restore'
]);

const SINGLE_FILE_MODES = new Set([
    'recover',
    'verify',
    'restore'
]);

// ======================================================
// SHARED UTILITIES
// ======================================================

const verified = rows =>
    rows.filter(row => row.status === 'verified');

const clean = rows =>
    rows.map(({ data, ...row }) => row);

const output = (name, data) => ({ name, data });

const json = value =>
    encoder.encode(JSON.stringify(value, null, 2));

function summarizeArchive(rows) {
    const total = rows.length;
    const valid = verified(rows).length;
    const failed = total - valid;

    let status;

    if (total === 0) {
        status = 'empty';
    } else if (failed === 0) {
        status = 'all-entries-verified';
    } else if (valid > 0) {
        status = 'partially-readable';
    } else {
        status = 'no-verified-entries';
    }

    return {
        status,
        total,
        verified: valid,
        failed,

        readablePercentage: total === 0
            ? null
            : Math.round((valid / total) * 10000) / 100
    };
}

// ======================================================
// REQUEST VALIDATION
// ======================================================

function validateRequest(request) {
    if (!request || typeof request !== 'object') {
        throw new Error('Invalid processing request.');
    }

    const { mode, files, password, expected } = request;

    if (!SUPPORTED_MODES.has(mode)) {
        throw new Error('Unsupported operation.');
    }

    if (!Array.isArray(files) || files.length === 0) {
        throw new Error('Select at least one file.');
    }

    if (files.length > E.MAX_ENTRIES) {
        throw new Error('Too many selected files.');
    }

    if (
        SINGLE_FILE_MODES.has(mode) &&
        files.length !== 1
    ) {
        throw new Error(
            'This operation requires exactly one file.'
        );
    }

    if (mode === 'compare' && files.length !== 2) {
        throw new Error(
            'Select an older and a newer ZIP archive.'
        );
    }

    if (
        mode === 'encrypt' &&
        files.length >= E.MAX_ENTRIES
    ) {
        throw new Error(
            'One archive entry is reserved for the manifest.'
        );
    }

    const individualLimit = mode === 'restore'
        ? E.ENCRYPTED_LIMIT
        : E.LIMIT;

    const totalLimit = mode === 'compare'
        ? 2 * E.LIMIT
        : individualLimit;

    let totalSize = 0;

    for (const file of files) {
        if (
            !file ||
            typeof file.name !== 'string' ||
            typeof file.arrayBuffer !== 'function' ||
            !Number.isSafeInteger(file.size) ||
            file.size < 0
        ) {
            throw new Error('Invalid selected file.');
        }

        if (file.size > individualLimit) {
            throw new Error(
                'A selected file exceeds the supported size limit.'
            );
        }

        totalSize += file.size;

        if (totalSize > totalLimit) {
            throw new Error(
                'Combined file size exceeds the supported limit.'
            );
        }
    }

    if (mode === 'encrypt' || mode === 'restore') {
        if (
            typeof password !== 'string' ||
            password.length === 0
        ) {
            throw new Error(
                'A backup password is required.'
            );
        }
    }

    if (
        mode === 'encrypt' &&
        password.length < MIN_PASSWORD_LENGTH
    ) {
        throw new Error(
            `Use at least ${MIN_PASSWORD_LENGTH} characters.`
        );
    }

    if (mode === 'verify' && expected !== undefined) {
        E.validateManifest(expected);
    }
}

// ======================================================
// FILE LOADING
// ======================================================

async function loadFiles(files, mode) {
    const inputs = [];

    const limit = mode === 'restore'
        ? E.ENCRYPTED_LIMIT
        : E.LIMIT;

    const totalLimit = mode === 'compare'
        ? 2 * E.LIMIT
        : limit;

    let totalSize = 0;

    for (const file of files) {
        const buffer = await file.arrayBuffer();

        if (!(buffer instanceof ArrayBuffer)) {
            throw new Error('Selected file data is invalid.');
        }

        const data = new Uint8Array(buffer);

        if (
            data.length !== file.size ||
            data.length > limit
        ) {
            throw new Error(
                'Selected file size is invalid.'
            );
        }

        totalSize += data.length;

        if (totalSize > totalLimit) {
            throw new Error(
                'Combined file size exceeds the supported limit.'
            );
        }

        inputs.push({
            name: file.webkitRelativePath || file.name,
            data,

            mime: typeof file.type === 'string'
                ? file.type
                : ''
        });
    }

    return inputs;
}

// ======================================================
// DOWNLOAD UTILITIES
// ======================================================

function individualExports(rows) {
    const downloads = [];

    const usedNames = new Set([
        'restora-report.json',
        'recovered.zip',
        'restored.zip',
        'manifest.json',
        'earlier-versions.zip',
        'backup.rst',
        'candidate.pdf'
    ]);

    for (const row of rows) {
        const basename = row.name.split('/').pop();

        if (!E.safePath(basename)) {
            continue;
        }

        const dot = basename.lastIndexOf('.');

        const stem = dot > 0
            ? basename.slice(0, dot)
            : basename;

        const extension = dot > 0
            ? basename.slice(dot)
            : '';

        let name = basename;
        let counter = 2;

        while (usedNames.has(name.toLowerCase())) {
            name = `${stem} (${counter})${extension}`;
            counter++;
        }

        usedNames.add(name.toLowerCase());

        downloads.push(output(name, row.data));
    }

    return downloads;
}

function exportArchive(rows, archiveName, report) {
    const downloads = [];

    if (rows.length === 0) {
        return downloads;
    }

    try {
        downloads.push(
            output(archiveName, E.makeZip(rows))
        );
    } catch {
        report.exportNote =
            'Combined export is unavailable within supported archive limits. Individual verified files remain available.';
    }

    downloads.push(...individualExports(rows));

    return downloads;
}

// ======================================================
// ADVANCED FILE INSPECTOR
// ======================================================

async function inspectFiles(inputs) {
    const report = await inspectAdvanced(inputs);

    const correctedFiles = [];

    for (let index = 0; index < inputs.length; index++) {
        const input = inputs[index];
        const inspected = report.entries[index];

        const extensionCheck = inspected.extensionCheck;

        if (
            !extensionCheck ||
            extensionCheck.mismatch !== true ||
            !extensionCheck.suggestedFilename
        ) {
            continue;
        }

        const suggestedName =
            extensionCheck.suggestedFilename;

        if (!E.safePath(suggestedName)) {
            inspected.correctedCopyAvailable = false;

            inspected.recommendations.push(
                'Automatic corrected-copy export is unavailable because the suggested filename is unsupported.'
            );

            continue;
        }

        correctedFiles.push({
            name: suggestedName,
            data: input.data
        });

        inspected.correctedCopyAvailable = true;

        inspected.recommendations.push(
            'A copy with the suggested extension is available for download. Its binary contents are unchanged.'
        );
    }

    const downloads = individualExports(correctedFiles);

    report.correctedCopies = downloads.length;

    report.correctedCopyNote =
        'Corrected-extension copies preserve the original bytes. Renaming does not repair, sanitize or validate file contents.';

    return {
        report,
        downloads
    };
}

// ======================================================
// ZIP RECOVERY
// ======================================================

async function recoverArchive(file) {
    const rows = await E.readZip(file.data);
    const good = verified(rows);

    const report = {
        format: 'ZIP',

        ...summarizeArchive(rows),

        entries: clean(rows),

        completeness:
            'Unknown without an independently trusted manifest',

        note:
            'Only entries that pass supported size and checksum verification are exported.'
    };

    const downloads = exportArchive(
        good,
        'recovered.zip',
        report
    );

    return { report, downloads };
}

// ======================================================
// PDF BOUNDARY EXTRACTION
// ======================================================

function recoverPDF(file) {
    const result = E.pdfCandidate(file.data);

    return {
        report: {
            format: 'PDF',
            status: 'candidate-extracted',
            originalSize: file.data.length,
            candidateSize: result.data.length,
            removedBytes: result.removed,
            structurallyVerified: false,
            note: result.note
        },

        downloads: [
            output('candidate.pdf', result.data)
        ]
    };
}

// ======================================================
// RECOVERY ROUTER
// ======================================================

async function recoverFile(file) {
    const format = E.identify(file.data);

    if (format === 'ZIP') {
        return recoverArchive(file);
    }

    if (format === 'Restora encrypted backup') {
        throw new Error(
            'Use Secure Backup Restoration to open this encrypted backup.'
        );
    }

    if (
        format === 'PDF' ||
        format === 'Unknown' ||
        format === 'Possible text'
    ) {
        return recoverPDF(file);
    }

    throw new Error(
        `Recovery is not supported for ${format} files.`
    );
}

// ======================================================
// BACKUP ASSURANCE
// ======================================================

async function verifyBackup(file, expected) {
    const rows = await E.readZip(file.data);
    const good = verified(rows);
    const summary = summarizeArchive(rows);

    const report = {
        format: 'ZIP',

        ...summary,

        entries: clean(rows),

        completeness:
            'Unknown without an independently trusted manifest'
    };

    if (expected !== undefined) {
        const verification = await E.verifyManifest(
            expected,
            good
        );

        const failedNames = new Set(
            rows
                .filter(row => row.status !== 'verified')
                .map(row => row.name)
        );

        let corrupted = 0;

        const results = verification.results.map(entry => {
            if (
                entry.status === 'missing' &&
                failedNames.has(entry.name)
            ) {
                corrupted++;

                return {
                    ...entry,
                    status: 'corrupted'
                };
            }

            return entry;
        });

        report.manifestVerification = {
            ...verification,

            valid:
                verification.valid &&
                summary.failed === 0,

            missing:
                verification.missing - corrupted,

            corrupted,

            results
        };

        report.completeness =
            report.manifestVerification.valid
                ? 'Matches supplied manifest'
                : 'Does not match supplied manifest';
    }

    const downloads = [
        output(
            'manifest.json',
            json(await E.manifest(good))
        )
    ];

    report.manifestNote =
        'The generated manifest records currently verified files only. It does not independently establish original backup completeness.';

    downloads.push(
        ...exportArchive(good, 'recovered.zip', report)
    );

    return { report, downloads };
}

// ======================================================
// DUPLICATE CONTENT DETECTION
// ======================================================

function findDuplicates(entries) {
    const groups = new Map();

    for (const entry of entries) {
        if (!groups.has(entry.sha256)) {
            groups.set(entry.sha256, []);
        }

        groups.get(entry.sha256).push(entry.name);
    }

    return [...groups.entries()]
        .filter(([, names]) => names.length > 1)
        .map(([sha256, names]) => ({
            sha256,
            count: names.length,
            names
        }));
}

// ======================================================
// BACKUP COMPARISON
// ======================================================

async function compareBackups(inputs) {
    const older = await E.readZip(inputs[0].data);
    const newer = await E.readZip(inputs[1].data);

    if (
        [...older, ...newer].some(
            row => row.status !== 'verified'
        )
    ) {
        throw new Error(
            'Both archives must pass entry verification before comparison.'
        );
    }

    const entries = E.compare(older, newer);

    const summary = {
        added: 0,
        missing: 0,
        modified: 0,
        unchanged: 0
    };

    for (const entry of entries) {
        summary[entry.status]++;
    }

    const changedNames = new Set(
        entries
            .filter(entry =>
                entry.status === 'missing' ||
                entry.status === 'modified'
            )
            .map(entry => entry.name)
    );

    const recoverable = older.filter(
        entry => changedNames.has(entry.name)
    );

    const report = {
        olderBackup: inputs[0].name,
        newerBackup: inputs[1].name,
        olderFileCount: older.length,
        newerFileCount: newer.length,

        ...summary,

        entries,

        duplicates: {
            older: findDuplicates(older),
            newer: findDuplicates(newer)
        },

        recoverableEarlierVersions: recoverable.length
    };

    const downloads = exportArchive(
        recoverable,
        'earlier-versions.zip',
        report
    );

    return { report, downloads };
}

// ======================================================
// SECURE BACKUP CREATION
// ======================================================

async function createSecureBackup(inputs, password) {
    for (const file of inputs) {
        if (!E.safePath(file.name)) {
            throw new Error(
                'A selected file has an unsupported path.'
            );
        }

        if (
            file.name.toLowerCase() ===
            MANIFEST_NAME.toLowerCase()
        ) {
            throw new Error(
                'A selected file uses the reserved manifest name.'
            );
        }
    }

    const entries = await E.manifest(inputs);
    const manifestData = json(entries);

    if (manifestData.length > MAX_MANIFEST_SIZE) {
        throw new Error(
            'Generated manifest exceeds the supported size limit.'
        );
    }

    const archive = E.makeZip([
        ...inputs,

        {
            name: MANIFEST_NAME,
            data: manifestData
        }
    ]);

    const encrypted = await E.encrypt(
        archive,
        password
    );

    return {
        report: {
            format: 'RST1',
            encryption: 'AES-256-GCM',
            keyDerivation: 'PBKDF2-SHA256',
            iterations: 600000,
            fileCount: entries.length,

            originalSize: inputs.reduce(
                (total, file) => total + file.data.length,
                0
            ),

            archiveSize: archive.length,
            encryptedSize: encrypted.length,

            entries,

            note:
                'Keep your password safe. Restora cannot restore an encrypted backup without the correct password.'
        },

        downloads: [
            output('backup.rst', encrypted)
        ]
    };
}

// ======================================================
// ENCRYPTED BACKUP RESTORATION
// ======================================================

async function restoreSecureBackup(file, password) {
    const archive = await E.decrypt(
        file.data,
        password
    );

    const rows = await E.readZip(archive);

    if (rows.some(row => row.status !== 'verified')) {
        throw new Error(
            'Restored archive failed entry verification.'
        );
    }

    const manifestRows = rows.filter(
        row =>
            row.name.toLowerCase() ===
            MANIFEST_NAME.toLowerCase()
    );

    if (
        manifestRows.length !== 1 ||
        manifestRows[0].name !== MANIFEST_NAME
    ) {
        throw new Error(
            'Backup manifest is missing or ambiguous.'
        );
    }

    const manifestRow = manifestRows[0];

    if (manifestRow.data.length > MAX_MANIFEST_SIZE) {
        throw new Error(
            'Backup manifest exceeds the supported size limit.'
        );
    }

    let expected;

    try {
        expected = JSON.parse(
            decoder.decode(manifestRow.data)
        );

        E.validateManifest(expected);

    } catch {
        throw new Error(
            'Backup manifest is invalid.'
        );
    }

    const entries = rows.filter(
        row => row !== manifestRow
    );

    const verification = await E.verifyManifest(
        expected,
        entries
    );

    if (!verification.valid) {
        throw new Error(
            'Backup manifest mismatch. Restoration was stopped.'
        );
    }

    const restoredArchive = E.makeZip(entries);

    return {
        report: {
            format: 'RST1',
            status: 'restored-and-verified',
            authenticated: true,
            fileCount: entries.length,
            restoredSize: restoredArchive.length,
            entries: clean(entries),
            verification,

            note:
                'The encrypted backup was authenticated and restored files match the embedded integrity manifest.'
        },

        downloads: [
            output('restored.zip', restoredArchive)
        ]
    };
}

// ======================================================
// MAIN PROCESSING CONTROLLER
// ======================================================

export async function processJob(request) {
    const start = performance.now();

    validateRequest(request);

    const {
        mode,
        files,
        password,
        expected
    } = request;

    const inputs = await loadFiles(files, mode);
    const first = inputs[0];

    let result;

    switch (mode) {
        case 'inspect':
            result = await inspectFiles(inputs);
            break;

        case 'recover':
            result = await recoverFile(first);
            break;

        case 'verify':
            result = await verifyBackup(first, expected);
            break;

        case 'compare':
            result = await compareBackups(inputs);
            break;

        case 'encrypt':
            result = await createSecureBackup(
                inputs,
                password
            );
            break;

        case 'restore':
            result = await restoreSecureBackup(
                first,
                password
            );
            break;

        default:
            throw new Error('Unsupported operation.');
    }

    const report = {
        ...result.report,

        operation: mode,

        processingTimeMs: Math.round(
            performance.now() - start
        ),

        processingLocation: 'browser-local'
    };

    return {
        report,

        downloads: [
            output(
                'restora-report.json',
                json(report)
            ),

            ...result.downloads
        ]
    };
}

// ======================================================
// WEB WORKER MESSAGE HANDLING
// ======================================================

if (
    typeof self !== 'undefined' &&
    typeof document === 'undefined' &&
    typeof self.postMessage === 'function'
) {
    let busy = false;

    self.onmessage = async ({ data }) => {
        if (busy) {
            self.postMessage({
                ok: false,

                error:
                    'Another operation is already running.'
            });

            return;
        }

        busy = true;

        try {
            const result = await processJob(data);

            self.postMessage({
                ok: true,
                ...result
            });

        } catch (error) {
            self.postMessage({
                ok: false,

                error: error instanceof Error
                    ? error.message
                    : 'An unexpected processing error occurred.'
            });

        } finally {
            busy = false;
        }
    };
}