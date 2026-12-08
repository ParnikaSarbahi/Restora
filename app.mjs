import {
    LIMIT,
    ENCRYPTED_LIMIT,
    MAX_ENTRIES
} from './engine.mjs';

// ======================================================
// CONFIGURATION
// ======================================================

const $ = id => document.getElementById(id);

const PROCESSING_TIMEOUT = 30000;
const MAX_MANIFEST_SIZE = 1024 * 1024;
const MIN_PASSWORD_LENGTH = 12;

const MODES = Object.freeze({
    inspect: {
        title: 'File Inspector',
        description:
            'Identify file formats, detect extension mismatches, inspect binary headers, verify fingerprints and examine structural findings.',
        multiple: true,
        accept: ''
    },

    recover: {
        title: 'File Recovery',
        description:
            'Recover verified ZIP entries or extract a PDF boundary candidate. PDF structural repair is not yet supported.',
        multiple: false,
        accept: ''
    },

    verify: {
        title: 'Backup Assurance',
        description:
            'Verify archive integrity and optionally compare its contents against a trusted backup manifest.',
        multiple: false,
        accept: '.zip'
    },

    compare: {
        title: 'Backup Comparison',
        description:
            'Compare older and newer ZIP backups to identify added, missing, modified and unchanged files.',
        multiple: false,
        accept: '.zip'
    },

    encrypt: {
        title: 'Secure Backup',
        description:
            'Create an authenticated AES-256-GCM encrypted backup with an embedded integrity manifest.',
        multiple: true,
        accept: ''
    },

    restore: {
        title: 'Restore Backup',
        description:
            'Decrypt a Restora backup and verify restored files against its embedded integrity manifest.',
        multiple: false,
        accept: '.rst'
    }
});

const LABELS = {
    name: 'File name',
    size: 'File size',
    mime: 'Declared MIME type',
    format: 'Detected format',
    signature: 'Binary signature',
    sha256: 'SHA-256 fingerprint',

    duplicate: 'Duplicate',
    duplicateOf: 'Duplicate of',
    duplicates: 'Duplicate files',

    status: 'Status',
    reason: 'Reason',

    oldHash: 'Previous SHA-256',
    newHash: 'Current SHA-256',

    verified: 'Verified',
    failed: 'Failed',
    total: 'Total files',
    unique: 'Unique files',

    added: 'Added',
    missing: 'Missing',
    modified: 'Modified',
    unchanged: 'Unchanged',
    corrupted: 'Corrupted',
    unexpected: 'Unexpected',
    expected: 'Expected files',

    extensionMismatches: 'Extension mismatches',
    mimeMismatches: 'MIME mismatches',
    structuralIssues: 'Files with structural issues',
    correctedCopies: 'Corrected copies',

    fileCount: 'Files',
    readablePercentage: 'Readable entries',
    processingTimeMs: 'Processing time',

    removedBytes: 'Removed bytes',
    originalSize: 'Original size',
    candidateSize: 'Candidate size',
    archiveSize: 'Archive size',
    encryptedSize: 'Encrypted size',
    restoredSize: 'Restored size',

    encryption: 'Encryption',
    keyDerivation: 'Key derivation',
    iterations: 'KDF iterations',

    recoverableEarlierVersions: 'Earlier versions available',
    authenticated: 'Authenticated',
    structurallyVerified: 'Structurally verified',

    hexadecimal: 'Hexadecimal bytes',
    ascii: 'ASCII',
    offset: 'Offset',

    extension: 'Current extension',
    suggestedFilename: 'Suggested filename',
    correctedCopyAvailable: 'Corrected copy available'
};

const STATUS_LABELS = {
    verified: 'Verified',
    failed: 'Failed',
    added: 'Added',
    missing: 'Missing',
    modified: 'Modified',
    unchanged: 'Unchanged',
    corrupted: 'Corrupted',
    unexpected: 'Unexpected',

    matches: 'Matches detected format',
    mismatch: 'Format mismatch',
    undetermined: 'Undetermined',

    empty: 'Empty archive',

    'all-entries-verified': 'All entries verified',
    'partially-readable': 'Partially readable',
    'no-verified-entries': 'No verified entries',

    'candidate-extracted': 'Unverified PDF candidate',
    'restored-and-verified': 'Restored and verified',

    'basic-checks-passed': 'Basic checks passed',

    'structural-issues-detected':
        'Structural issues detected',

    'archive-entry-issues-detected':
        'Archive entry issues detected',

    'archive-entries-verified':
        'Supported archive entries verified',

    'archive-validation-failed':
        'Archive validation failed',

    'not-validated':
        'Structural validation unavailable'
};

// ======================================================
// APPLICATION STATE
// ======================================================

let mode = 'inspect';
let activeJob = null;

const objectUrls = new Set();

// ======================================================
// DOM UTILITIES
// ======================================================

function element(tag, className = '', text) {
    const node = document.createElement(tag);

    if (className) {
        node.className = className;
    }

    if (text !== undefined) {
        node.textContent = String(text);
    }

    return node;
}

function labelFor(key) {
    if (Object.hasOwn(LABELS, key)) {
        return LABELS[key];
    }

    return key
        .replace(/([A-Z])/g, ' $1')
        .replace(/^./, char => char.toUpperCase());
}

function statusLabel(status) {
    return Object.hasOwn(STATUS_LABELS, status)
        ? STATUS_LABELS[status]
        : String(status);
}

function setStatus(message, type = 'info') {
    const status = $('status');

    status.textContent = message;
    status.dataset.type = type;
    status.className = `status status-${type}`;
}

function createSection(title, className = 'result-section') {
    const section = element('section', className);

    section.append(
        element('h3', 'result-title', title)
    );

    return section;
}

function createDetails(title, className = 'full-report') {
    const details = element('details', className);

    details.append(
        element('summary', '', title)
    );

    return details;
}

function createNotice(message, type = 'info') {
    const notice = element(
        'p',
        `status status-${type}`,
        message
    );

    notice.dataset.type = type;

    return notice;
}

function createStatusBadge(status, text) {
    const badge = element(
        'span',
        'result-status',
        text ?? statusLabel(status)
    );

    badge.dataset.status = status;

    return badge;
}

function addField({
    id,
    label,
    type,
    required = false,
    accept = ''
}) {
    const wrapper = element('div', 'field');

    const fieldLabel = element(
        'label',
        'field-label',
        label
    );

    fieldLabel.htmlFor = id;

    const input = document.createElement('input');

    input.id = id;
    input.name = id;
    input.type = type;
    input.required = required;

    if (accept) {
        input.accept = accept;
    }

    wrapper.append(fieldLabel, input);

    $('extra').append(wrapper);

    return input;
}

function addHint(message) {
    $('extra').append(
        element('p', 'field-hint', message)
    );
}

// ======================================================
// DISPLAY FORMATTING
// ======================================================

function formatBytes(value) {
    if (!Number.isFinite(value) || value < 0) {
        return 'Unknown';
    }

    if (value < 1024) {
        return `${value} B`;
    }

    if (value < 1024 * 1024) {
        return `${(value / 1024).toFixed(2)} KiB`;
    }

    return `${(value / (1024 * 1024)).toFixed(2)} MiB`;
}

function formatDuration(value) {
    if (!Number.isFinite(value)) {
        return 'Unknown';
    }

    return value < 1000
        ? `${value} ms`
        : `${(value / 1000).toFixed(2)} s`;
}

function formatValue(key, value) {
    if (value === null || value === undefined) {
        return '—';
    }

    if (typeof value === 'boolean') {
        return value ? 'Yes' : 'No';
    }

    if (key === 'status') {
        return statusLabel(value);
    }

    if (
        typeof value === 'number' &&
        (
            key === 'size' ||
            key.endsWith('Size') ||
            key.endsWith('Bytes')
        )
    ) {
        return formatBytes(value);
    }

    if (key === 'processingTimeMs') {
        return formatDuration(value);
    }

    if (key === 'readablePercentage') {
        return `${value}%`;
    }

    if (Array.isArray(value)) {
        return value.map(item =>
            typeof item === 'object'
                ? JSON.stringify(item)
                : String(item)
        ).join(', ');
    }

    if (typeof value === 'object') {
        return JSON.stringify(value);
    }

    return String(value);
}

// ======================================================
// RESOURCE MANAGEMENT
// ======================================================

function releaseDownloads() {
    for (const url of objectUrls) {
        URL.revokeObjectURL(url);
    }

    objectUrls.clear();
}

function clearResults() {
    releaseDownloads();

    $('results').replaceChildren();
    $('downloads').replaceChildren();
}

function clearPasswords() {
    for (const id of ['password', 'confirmation']) {
        const input = $(id);

        if (input) {
            input.value = '';
        }
    }
}

window.addEventListener('pagehide', () => {
    releaseDownloads();

    if (activeJob) {
        clearTimeout(activeJob.timer);
        activeJob.worker?.terminate();
        activeJob = null;

        setBusy(false);
        setStatus('Processing stopped.');
    }

    clearPasswords();
});

// ======================================================
// TOOL SELECTION
// ======================================================

function selectMode(nextMode) {
    if (
        activeJob ||
        !Object.hasOwn(MODES, nextMode)
    ) {
        return;
    }

    clearPasswords();
    clearResults();

    mode = nextMode;

    const configuration = MODES[mode];

    $('heading').textContent = configuration.title;

    $('description').textContent =
        configuration.description;

    $('files').value = '';
    $('files').multiple = configuration.multiple;
    $('files').accept = configuration.accept;

    $('filelabel').textContent =
        mode === 'compare'
            ? 'Older ZIP backup'
            : configuration.multiple
                ? 'Select files'
                : 'Select file';

    $('extra').replaceChildren();

    setStatus('');

    for (const button of $('tools').children) {
        const selected =
            button.dataset.mode === mode;

        button.setAttribute(
            'aria-pressed',
            String(selected)
        );

        button.classList.toggle('active', selected);
    }

    if (mode === 'inspect') {
        addHint(
            'Inspection reports include file fingerprints and a preview of the first 64 bytes. Treat downloaded reports as potentially sensitive.'
        );
    }

    if (mode === 'compare') {
        addField({
            id: 'newer',
            label: 'Newer ZIP backup',
            type: 'file',
            required: true,
            accept: '.zip'
        });

        addHint(
            'Select the older backup first. Changes are measured relative to the newer backup.'
        );
    }

    if (mode === 'verify') {
        addField({
            id: 'manifest',
            label: 'Optional trusted manifest',
            type: 'file',
            accept: '.json,application/json'
        });

        addHint(
            'Without an independently trusted manifest, Restora can verify readable entries but cannot establish original backup completeness.'
        );
    }

    if (mode === 'encrypt' || mode === 'restore') {
        const password = addField({
            id: 'password',
            label: 'Backup password',
            type: 'password',
            required: true
        });

        password.autocomplete =
            mode === 'encrypt'
                ? 'new-password'
                : 'current-password';

        if (mode === 'encrypt') {
            password.minLength = MIN_PASSWORD_LENGTH;

            const confirmation = addField({
                id: 'confirmation',
                label: 'Confirm password',
                type: 'password',
                required: true
            });

            confirmation.autocomplete = 'new-password';
            confirmation.minLength = MIN_PASSWORD_LENGTH;

            addHint(
                'Use a strong password of at least 12 characters. Lost passwords cannot be recovered by Restora.'
            );
        }
    }
}

function initializeTools() {
    $('tools').replaceChildren();

    for (const [key, configuration] of Object.entries(MODES)) {
        const button = element(
            'button',
            'tool-button',
            configuration.title
        );

        button.type = 'button';
        button.dataset.mode = key;

        button.addEventListener('click', () => {
            selectMode(key);
        });

        $('tools').append(button);
    }

    selectMode(mode);
}

// ======================================================
// INPUT VALIDATION
// ======================================================

function collectFiles() {
    const files = Array.from($('files').files);

    if (mode === 'compare') {
        const newer = Array.from($('newer').files);

        if (files.length !== 1 || newer.length !== 1) {
            throw new Error(
                'Select both an older and a newer ZIP backup.'
            );
        }

        files.push(...newer);
    }

    if (files.length === 0) {
        throw new Error('Select at least one file.');
    }

    if (files.length > MAX_ENTRIES) {
        throw new Error(
            `Select no more than ${MAX_ENTRIES} files.`
        );
    }

    if (
        ['recover', 'verify', 'restore'].includes(mode) &&
        files.length !== 1
    ) {
        throw new Error(
            'This operation requires exactly one file.'
        );
    }

    if (
        mode === 'encrypt' &&
        files.length >= MAX_ENTRIES
    ) {
        throw new Error(
            `Select no more than ${MAX_ENTRIES - 1} files. One entry is reserved for the manifest.`
        );
    }

    const individualLimit = mode === 'restore'
        ? ENCRYPTED_LIMIT
        : LIMIT;

    const combinedLimit = mode === 'compare'
        ? 2 * LIMIT
        : individualLimit;

    let totalSize = 0;

    for (const file of files) {
        if (file.size > individualLimit) {
            throw new Error(
                `${file.name} exceeds the supported ${formatBytes(individualLimit)} file size limit.`
            );
        }

        totalSize += file.size;

        if (totalSize > combinedLimit) {
            throw new Error(
                `Combined file size exceeds ${formatBytes(combinedLimit)}.`
            );
        }
    }

    return files;
}

function collectPassword() {
    if (!['encrypt', 'restore'].includes(mode)) {
        return undefined;
    }

    const password = $('password')?.value ?? '';

    if (!password) {
        throw new Error('A backup password is required.');
    }

    if (mode === 'encrypt') {
        if (password.length < MIN_PASSWORD_LENGTH) {
            throw new Error(
                `Use at least ${MIN_PASSWORD_LENGTH} characters.`
            );
        }

        if (password !== $('confirmation').value) {
            throw new Error('Passwords do not match.');
        }
    }

    return password;
}

async function collectManifest() {
    const file = $('manifest')?.files[0];

    if (!file) {
        return undefined;
    }

    if (file.size > MAX_MANIFEST_SIZE) {
        throw new Error(
            'Manifest exceeds the supported 1 MiB size limit.'
        );
    }

    let manifest;

    try {
        manifest = JSON.parse(await file.text());
    } catch {
        throw new Error(
            'The selected manifest is not valid JSON.'
        );
    }

    if (!Array.isArray(manifest)) {
        throw new Error(
            'The manifest must contain an array of file entries.'
        );
    }

    return manifest;
}

// ======================================================
// PROCESSING STATE
// ======================================================

function setBusy(busy) {
    $('run').disabled = busy;
    $('cancel').hidden = !busy;
    $('files').disabled = busy;

    $('form').setAttribute(
        'aria-busy',
        String(busy)
    );

    $('run').textContent =
        busy ? 'Processing…' : 'Run tool';

    for (const button of $('tools').children) {
        button.disabled = busy;
    }

    for (const input of $('extra').querySelectorAll('input')) {
        input.disabled = busy;
    }
}

function isCurrentJob(job) {
    return activeJob === job;
}

function finishJob(job, message, type = 'info') {
    if (!isCurrentJob(job)) {
        return;
    }

    clearTimeout(job.timer);

    job.worker?.terminate();

    activeJob = null;

    setBusy(false);
    clearPasswords();
    setStatus(message, type);
}

function cancelJob() {
    if (!activeJob) {
        return;
    }

    finishJob(
        activeJob,
        'Operation cancelled. Original files remain unchanged.',
        'info'
    );
}

// ======================================================
// SHARED METRIC RENDERER
// ======================================================

function renderMetrics(source, keys, container) {
    const metrics = element('div', 'summary-grid');

    for (const key of keys) {
        const value = source[key];

        if (
            value === undefined ||
            value === null ||
            typeof value === 'object'
        ) {
            continue;
        }

        const card = element('div', 'metric-card');

        card.dataset.metric = key;

        card.append(
            element(
                'span',
                'metric-label',
                labelFor(key)
            ),

            element(
                'strong',
                'metric-value',
                formatValue(key, value)
            )
        );

        metrics.append(card);
    }

    if (metrics.children.length > 0) {
        container.append(metrics);
    }
}

// ======================================================
// RESULT SUMMARY
// ======================================================

function renderSummary(report, container) {
    const summary = createSection(
        'Operation summary',
        'result-summary'
    );

    if (report.status) {
        summary.append(
            createStatusBadge(report.status)
        );
    }

    renderMetrics(
        report,

        [
            'total',
            'unique',
            'duplicates',

            'extensionMismatches',
            'mimeMismatches',
            'structuralIssues',
            'correctedCopies',

            'verified',
            'failed',
            'readablePercentage',

            'added',
            'missing',
            'modified',
            'unchanged',

            'recoverableEarlierVersions',
            'fileCount',

            'originalSize',
            'candidateSize',
            'removedBytes',
            'archiveSize',
            'encryptedSize',
            'restoredSize',

            'processingTimeMs'
        ],

        summary
    );

    container.append(summary);
}

// ======================================================
// GENERIC TABLE RENDERER
// ======================================================

function renderTable(
    entries,
    title,
    container,
    columns = null
) {
    if (!Array.isArray(entries) || entries.length === 0) {
        return;
    }

    const section = createSection(title);

    const wrapper = element('div', 'table-wrap');
    const table = element('table', 'result-table');

    const keys = columns ?? [
        ...new Set(
            entries.flatMap(entry =>
                Object.keys(entry)
            )
        )
    ].filter(key => key !== 'data');

    const header = table.createTHead().insertRow();

    for (const key of keys) {
        const th = element(
            'th',
            '',
            labelFor(key)
        );

        th.scope = 'col';

        header.append(th);
    }

    const body = table.createTBody();

    for (const entry of entries) {
        const row = body.insertRow();

        for (const key of keys) {
            const cell = row.insertCell();

            cell.textContent = formatValue(
                key,
                entry[key]
            );

            if (key === 'status') {
                cell.dataset.status = entry[key] ?? '';
                cell.className = 'entry-status';
            }

            if (
                [
                    'sha256',
                    'oldHash',
                    'newHash',
                    'signature',
                    'hexadecimal',
                    'offset',
                    'ascii'
                ].includes(key)
            ) {
                cell.classList.add('fingerprint');
            }
        }
    }

    wrapper.append(table);
    section.append(wrapper);
    container.append(section);
}

// ======================================================
// KEY-VALUE DETAILS
// ======================================================

function renderProperties(properties, container) {
    const entries = Object.entries(properties)
        .filter(([, value]) => value !== undefined);

    if (entries.length === 0) {
        return;
    }

    const list = element('dl', 'property-list');

    for (const [key, value] of entries) {
        const row = element('div', 'property-row');

        row.append(
            element(
                'dt',
                'property-label',
                labelFor(key)
            ),

            element(
                'dd',
                'property-value',
                formatValue(key, value)
            )
        );

        list.append(row);
    }

    container.append(list);
}

// ======================================================
// CLIPBOARD UTILITIES
// ======================================================

function createCopyButton(value, label) {
    const button = element(
        'button',
        'download-button copy-button',
        'Copy'
    );

    button.type = 'button';

    button.setAttribute(
        'aria-label',
        `Copy ${label}`
    );

    button.addEventListener('click', async () => {
        try {
            if (!navigator.clipboard?.writeText) {
                throw new Error('Clipboard unavailable');
            }

            await navigator.clipboard.writeText(value);

            button.textContent = 'Copied';

        } catch {
            button.textContent = 'Copy unavailable';

        } finally {
            setTimeout(() => {
                button.textContent = 'Copy';
            }, 2000);
        }
    });

    return button;
}

// ======================================================
// FILE INSPECTOR — INTEGRITY FINGERPRINT
// ======================================================

function renderFingerprint(entry, container) {
    if (typeof entry.sha256 !== 'string') {
        return;
    }

    const section = element(
        'section',
        'inspection-subsection'
    );

    section.append(
        element(
            'h4',
            'inspection-subtitle',
            'Integrity fingerprint'
        )
    );

    const fingerprint = element(
        'div',
        'fingerprint-panel'
    );

    fingerprint.append(
        element(
            'span',
            'property-label',
            'SHA-256'
        ),

        element(
            'code',
            'fingerprint fingerprint-value',
            entry.sha256
        ),

        createCopyButton(
            entry.sha256,
            'SHA-256 fingerprint'
        )
    );

    section.append(fingerprint);

    section.append(
        element(
            'p',
            'field-hint',
            'Identical SHA-256 fingerprints indicate matching file contents with extremely high confidence.'
        )
    );

    container.append(section);
}

// ======================================================
// FILE INSPECTOR — FORMAT VALIDATION
// ======================================================

function renderFormatChecks(entry, container) {
    const section = element(
        'section',
        'inspection-subsection'
    );

    section.append(
        element(
            'h4',
            'inspection-subtitle',
            'Format validation'
        )
    );

    const checks = element(
        'div',
        'inspection-checks'
    );

    const extension = entry.extensionCheck;

    if (extension) {
        const card = element(
            'div',
            'inspection-check'
        );

        card.append(
            element(
                'strong',
                'inspection-check-title',
                'Filename extension'
            )
        );

        const extensionStatus =
            extension.status === 'missing'
                ? 'Filename extension missing'
                : statusLabel(extension.status);

        card.append(
            createStatusBadge(
                extension.status,
                extensionStatus
            )
        );

        renderProperties(
            {
                extension:
                    extension.extension
                        ? `.${extension.extension}`
                        : 'None',

                expectedExtensions:
                    extension.expectedExtensions?.map(
                        value => `.${value}`
                    ),

                suggestedFilename:
                    extension.suggestedFilename ?? undefined
            },

            card
        );

        if (extension.mismatch === true) {
            card.append(
                createNotice(
                    'The filename extension differs from the detected format or is missing. Renaming does not repair file contents.',
                    'warning'
                )
            );
        }

        checks.append(card);
    }

    const mime = entry.mimeCheck;

    if (mime) {
        const card = element(
            'div',
            'inspection-check'
        );

        card.append(
            element(
                'strong',
                'inspection-check-title',
                'Declared MIME type'
            ),

            createStatusBadge(mime.status)
        );

        renderProperties(
            {
                mime: mime.declared || 'Not provided',

                expectedMimeTypes:
                    mime.expectedMimeTypes
            },

            card
        );

        if (mime.mismatch === true) {
            card.append(
                createNotice(
                    'The declared MIME type differs from the detected file format.',
                    'warning'
                )
            );
        }

        if (mime.status === 'undetermined') {
            card.append(
                element(
                    'p',
                    'field-hint',
                    'The available MIME information is insufficient for a reliable comparison.'
                )
            );
        }

        checks.append(card);
    }

    if (checks.children.length > 0) {
        section.append(checks);
        container.append(section);
    }
}

// ======================================================
// FILE INSPECTOR — STRUCTURAL DIAGNOSTICS
// ======================================================

function renderStructuralDiagnostics(entry, container) {
    const structure = entry.structure;

    if (!structure || typeof structure !== 'object') {
        return;
    }

    const section = element(
        'section',
        'inspection-subsection'
    );

    section.append(
        element(
            'h4',
            'inspection-subtitle',
            'Structural diagnostics'
        ),

        createStatusBadge(
            structure.status ?? 'not-validated'
        )
    );

    if (
        structure.details &&
        typeof structure.details === 'object'
    ) {
        renderProperties(
            structure.details,
            section
        );
    }

    const issues = Array.isArray(structure.issues)
        ? structure.issues
        : [];

    if (issues.length > 0) {
        const issuePanel = element(
            'div',
            'inspection-issues'
        );

        issuePanel.append(
            element(
                'strong',
                '',
                `${issues.length} reported finding${issues.length === 1 ? '' : 's'}`
            )
        );

        const list = element('ul', 'finding-list');

        for (const issue of issues) {
            let message;

            if (typeof issue === 'string') {
                message = issue;

            } else if (
                issue &&
                typeof issue === 'object'
            ) {
                message = [
                    issue.name,
                    issue.reason
                ].filter(Boolean).join(': ');

            } else {
                message = String(issue);
            }

            list.append(
                element('li', '', message)
            );
        }

        issuePanel.append(list);
        section.append(issuePanel);

    } else if (structure.status === 'not-validated') {
        section.append(
            createNotice(
                'Structural validation is unavailable for this format.',
                'info'
            )
        );

    } else {
        section.append(
            element(
                'p',
                'field-hint',
                'No issues were reported by the implemented checks. This does not establish complete file validity.'
            )
        );
    }

    if (structure.note) {
        section.append(
            createNotice(
                structure.note,
                'info'
            )
        );
    }

    container.append(section);
}

// ======================================================
// FILE INSPECTOR — HEXADECIMAL VIEWER
// ======================================================

function renderHexViewer(entry, container) {
    const header = entry.header;

    if (!header || !Array.isArray(header.rows)) {
        return;
    }

    const details = createDetails(
        `Binary header — ${header.inspectedBytes} bytes`,
        'hex-viewer'
    );

    const content = element(
        'div',
        'hex-viewer-content'
    );

    content.append(
        element(
            'p',
            'field-hint',
            'The first bytes of the selected file are displayed as hexadecimal values and printable ASCII characters.'
        )
    );

    if (header.rows.length === 0) {
        content.append(
            element(
                'p',
                'muted',
                'This file contains no bytes.'
            )
        );

    } else {
        const wrapper = element(
            'div',
            'table-wrap'
        );

        const table = element(
            'table',
            'result-table hex-table'
        );

        const columns = [
            'offset',
            'hexadecimal',
            'ascii'
        ];

        const head = table.createTHead().insertRow();

        for (const key of columns) {
            const th = element(
                'th',
                '',
                labelFor(key)
            );

            th.scope = 'col';
            head.append(th);
        }

        const body = table.createTBody();

        for (const item of header.rows) {
            const row = body.insertRow();

            for (const key of columns) {
                const cell = row.insertCell();

                cell.className = `hex-cell hex-${key}`;
                cell.textContent = item[key] ?? '';
            }
        }

        wrapper.append(table);
        content.append(wrapper);

        const formattedHeader = header.rows.map(
            row =>
                `${row.offset}  ${row.hexadecimal.padEnd(47)}  ${row.ascii}`
        ).join('\n');

        content.append(
            createCopyButton(
                formattedHeader,
                'hexadecimal header'
            )
        );
    }

    content.append(
        element(
            'p',
            'field-hint',
            'Binary headers can contain readable file content. Avoid sharing inspection reports containing sensitive information.'
        )
    );

    details.append(content);
    container.append(details);
}

// ======================================================
// FILE INSPECTOR — RECOMMENDATIONS
// ======================================================

function renderRecommendations(entry, container) {
    if (
        !Array.isArray(entry.recommendations) ||
        entry.recommendations.length === 0
    ) {
        return;
    }

    const section = element(
        'section',
        'inspection-subsection'
    );

    section.append(
        element(
            'h4',
            'inspection-subtitle',
            'Recommended actions'
        )
    );

    const list = element(
        'ul',
        'recommendation-list'
    );

    for (const recommendation of entry.recommendations) {
        list.append(
            element(
                'li',
                '',
                recommendation
            )
        );
    }

    section.append(list);

    if (entry.correctedCopyAvailable === true) {
        section.append(
            createNotice(
                'A corrected-extension copy is available in the downloads section. Its original binary contents have not been modified.',
                'info'
            )
        );
    }

    container.append(section);
}

// ======================================================
// FILE INSPECTOR — INDIVIDUAL FILE CARDS
// ======================================================

function renderInspectionCard(entry, index) {
    const card = element(
        'article',
        'inspection-card'
    );

    const heading = element(
        'div',
        'inspection-card-header'
    );

    const identity = element(
        'div',
        'inspection-identity'
    );

    identity.append(
        element(
            'span',
            'inspection-file-number',
            `File ${index + 1}`
        ),

        element(
            'h4',
            'inspection-filename',
            entry.name
        ),

        element(
            'p',
            'inspection-file-meta',
            `${entry.format} · ${formatBytes(entry.size)}`
        )
    );

    heading.append(identity);

    const badges = element(
        'div',
        'inspection-badges'
    );

    if (entry.extensionCheck?.mismatch === true) {
        badges.append(
            createStatusBadge(
                'mismatch',
                'Extension mismatch'
            )
        );
    }

    if (entry.mimeCheck?.mismatch === true) {
        badges.append(
            createStatusBadge(
                'mismatch',
                'MIME mismatch'
            )
        );
    }

    if (entry.structure?.issues?.length > 0) {
        badges.append(
            createStatusBadge(
                'structural-issues-detected',
                'Structural findings'
            )
        );
    }

    if (entry.duplicate === true) {
        badges.append(
            createStatusBadge(
                'duplicate',
                'Duplicate content'
            )
        );
    }

    if (badges.children.length > 0) {
        heading.append(badges);
    }

    card.append(heading);

    const overview = element(
        'div',
        'inspection-overview'
    );

    renderProperties(
        {
            format: entry.format,
            size: entry.size,
            mime: entry.mime,
            signature: entry.signature,
            duplicate: entry.duplicate,

            duplicateOf:
                entry.duplicateOf ?? undefined
        },

        overview
    );

    card.append(overview);

    renderFingerprint(entry, card);

    renderFormatChecks(entry, card);

    renderStructuralDiagnostics(entry, card);

    renderHexViewer(entry, card);

    renderRecommendations(entry, card);

    return card;
}

function renderInspectionResults(report, container) {
    if (!Array.isArray(report.entries)) {
        return;
    }

    const section = createSection(
        'File inspection results',
        'inspection-results'
    );

    const cards = element(
        'div',
        'inspection-cards'
    );

    for (const [index, entry] of report.entries.entries()) {
        cards.append(
            renderInspectionCard(entry, index)
        );
    }

    section.append(cards);
    container.append(section);
}

// ======================================================
// MANIFEST VERIFICATION
// ======================================================

function renderManifestVerification(report, container) {
    const verification =
        report.manifestVerification ??
        report.verification;

    if (!verification) {
        return;
    }

    const section = createSection(
        'Manifest verification',
        'manifest-result'
    );

    section.append(
        element(
            'p',

            verification.valid
                ? 'verification-success'
                : 'verification-failure',

            verification.valid
                ? 'Files match the supplied manifest.'
                : 'Integrity or completeness differences detected.'
        )
    );

    renderMetrics(
        verification,

        [
            'expected',
            'verified',
            'missing',
            'modified',
            'corrupted',
            'unexpected'
        ],

        section
    );

    renderTable(
        verification.results,
        'Manifest comparison details',
        section
    );

    container.append(section);
}

// ======================================================
// BACKUP COMPARISON — DUPLICATE GROUPS
// ======================================================

function renderDuplicateGroups(report, container) {
    if (
        !report.duplicates ||
        typeof report.duplicates !== 'object'
    ) {
        return;
    }

    const section = createSection(
        'Duplicate content groups',
        'duplicate-section'
    );

    for (const key of ['older', 'newer']) {
        const groups = report.duplicates[key] ?? [];

        section.append(
            element(
                'h4',
                '',
                key === 'older'
                    ? 'Older backup'
                    : 'Newer backup'
            )
        );

        if (groups.length === 0) {
            section.append(
                element(
                    'p',
                    'muted',
                    'No duplicate content groups found.'
                )
            );

            continue;
        }

        for (const group of groups) {
            const details = createDetails(
                `${group.count} files contain identical data`,
                'duplicate-group'
            );

            details.append(
                element(
                    'p',
                    'fingerprint',
                    group.sha256
                )
            );

            const list = document.createElement('ul');

            for (const name of group.names) {
                list.append(
                    element('li', '', name)
                );
            }

            details.append(list);
            section.append(details);
        }
    }

    container.append(section);
}

// ======================================================
// OPERATION DETAILS
// ======================================================

function renderOperationDetails(report, container) {
    const properties = {};

    const keys = [
        'format',
        'encryption',
        'keyDerivation',
        'iterations',
        'authenticated',
        'structurallyVerified',
        'olderBackup',
        'newerBackup',
        'olderFileCount',
        'newerFileCount',
        'processingLocation'
    ];

    for (const key of keys) {
        if (report[key] !== undefined) {
            properties[key] = report[key];
        }
    }

    if (Object.keys(properties).length === 0) {
        return;
    }

    const section = createSection(
        'Technical details'
    );

    renderProperties(properties, section);

    container.append(section);
}

// ======================================================
// REPORT NOTES AND LIMITATIONS
// ======================================================

function renderNotes(report, container) {
    const notes = [
        report.completeness,
        report.note,
        report.manifestNote,
        report.exportNote,
        report.correctedCopyNote
    ].filter(value =>
        typeof value === 'string' &&
        value.length > 0
    );

    if (report.structurallyVerified === false) {
        notes.push(
            'The extracted PDF candidate has not been validated for page readability or structural correctness.'
        );
    }

    if (report.operation === 'inspect') {
        notes.push(
            'Inspection reports may include file names, fingerprints and previews of file contents. Review them before sharing.'
        );
    }

    if (report.operation === 'encrypt') {
        notes.push(
            'The downloadable JSON report is not encrypted and may contain file names and integrity fingerprints.'
        );
    }

    if (notes.length === 0) {
        return;
    }

    const section = createSection(
        'Important findings and limitations',
        'result-notes'
    );

    for (const note of new Set(notes)) {
        section.append(
            element('p', '', note)
        );
    }

    container.append(section);
}

function renderFullReport(report, container) {
    const details = createDetails(
        'View full technical report'
    );

    details.append(
        element(
            'pre',
            '',
            JSON.stringify(report, null, 2)
        )
    );

    container.append(details);
}

// ======================================================
// DOWNLOAD MANAGEMENT
// ======================================================

function downloadMime(name) {
    const lower = name.toLowerCase();

    if (lower.endsWith('.json')) {
        return 'application/json';
    }

    if (lower.endsWith('.zip')) {
        return 'application/zip';
    }

    if (lower.endsWith('.pdf')) {
        return 'application/pdf';
    }

    return 'application/octet-stream';
}

function downloadFile(name, data) {
    const blob = new Blob(
        [data],
        {
            type: downloadMime(name)
        }
    );

    const url = URL.createObjectURL(blob);

    objectUrls.add(url);

    const anchor = document.createElement('a');

    anchor.href = url;
    anchor.download = name;

    document.body.append(anchor);

    try {
        anchor.click();
    } finally {
        anchor.remove();
    }

    setTimeout(() => {
        URL.revokeObjectURL(url);
        objectUrls.delete(url);
    }, 30000);
}

function describeDownload(download, operation) {
    if (download.name === 'restora-report.json') {
        return 'Technical inspection and processing report';
    }

    if (download.name === 'manifest.json') {
        return 'SHA-256 integrity manifest';
    }

    if (download.name === 'backup.rst') {
        return 'Authenticated encrypted backup';
    }

    if (download.name === 'restored.zip') {
        return 'Restored and manifest-verified files';
    }

    if (download.name === 'recovered.zip') {
        return 'Archive containing verified entries';
    }

    if (download.name === 'earlier-versions.zip') {
        return 'Earlier versions of missing or modified files';
    }

    if (download.name === 'candidate.pdf') {
        return 'Unverified PDF boundary candidate';
    }

    if (operation === 'inspect') {
        return 'Corrected-extension copy; original bytes unchanged';
    }

    return 'Individual exported file';
}

function renderDownloads(downloads, operation) {
    const container = $('downloads');

    container.replaceChildren();

    if (
        !Array.isArray(downloads) ||
        downloads.length === 0
    ) {
        return;
    }

    container.append(
        element(
            'h3',
            'result-title',
            'Available downloads'
        )
    );

    if (operation === 'inspect') {
        container.append(
            element(
                'p',
                'field-hint',
                'Corrected-extension copies are not repaired or sanitized files. Open downloaded files only when you trust their contents.'
            )
        );
    }

    const list = element(
        'div',
        'download-list'
    );

    for (const download of downloads) {
        if (
            !download ||
            typeof download.name !== 'string' ||
            !(download.data instanceof Uint8Array)
        ) {
            continue;
        }

        const row = element(
            'div',
            'download-row'
        );

        const information = element(
            'div',
            'download-info'
        );

        information.append(
            element(
                'strong',
                'download-name',
                download.name
            ),

            element(
                'span',
                'download-size',
                formatBytes(download.data.length)
            ),

            element(
                'span',
                'download-description',
                describeDownload(
                    download,
                    operation
                )
            )
        );

        const button = element(
            'button',
            'download-button',
            'Download'
        );

        button.type = 'button';

        button.setAttribute(
            'aria-label',
            `Download ${download.name}`
        );

        button.addEventListener('click', () => {
            try {
                downloadFile(
                    download.name,
                    download.data
                );

            } catch {
                setStatus(
                    'Unable to download this file.',
                    'error'
                );
            }
        });

        row.append(information, button);
        list.append(row);
    }

    container.append(list);
}

// ======================================================
// MAIN RESULT RENDERER
// ======================================================

function renderResult(result) {
    if (
        !result ||
        !result.report ||
        typeof result.report !== 'object' ||
        !Array.isArray(result.downloads)
    ) {
        throw new Error(
            'The processing engine returned an invalid result.'
        );
    }

    clearResults();

    const { report, downloads } = result;

    const container = $('results');

    renderSummary(report, container);

    if (report.operation === 'inspect') {
        renderInspectionResults(
            report,
            container
        );

    } else {
        renderOperationDetails(
            report,
            container
        );

        renderTable(
            report.entries,
            'File details',
            container
        );
    }

    renderManifestVerification(
        report,
        container
    );

    renderDuplicateGroups(
        report,
        container
    );

    renderNotes(
        report,
        container
    );

    renderFullReport(
        report,
        container
    );

    renderDownloads(
        downloads,
        report.operation
    );
}

// ======================================================
// COMPLETION MESSAGES
// ======================================================

function completionMessage(report) {
    if (report.operation === 'inspect') {
        const issues =
            (report.extensionMismatches ?? 0) +
            (report.mimeMismatches ?? 0) +
            (report.structuralIssues ?? 0);

        if (issues > 0) {
            return {
                message:
                    'Inspection completed. Format mismatches or structural findings require your attention.',
                type: 'warning'
            };
        }

        return {
            message:
                'Inspection completed. Review the detected formats, fingerprints and supported diagnostic checks.',
            type: 'success'
        };
    }

    if (report.status === 'candidate-extracted') {
        return {
            message:
                'PDF candidate extracted. Readability and structural validity are not verified.',
            type: 'warning'
        };
    }

    if (report.status === 'partially-readable') {
        return {
            message:
                'Processing completed with failed archive entries. Review the recovered files and integrity report.',
            type: 'warning'
        };
    }

    if (report.status === 'no-verified-entries') {
        return {
            message:
                'No archive entries passed verification.',
            type: 'warning'
        };
    }

    if (report.manifestVerification?.valid === false) {
        return {
            message:
                'Backup inspection completed. Manifest differences were detected.',
            type: 'warning'
        };
    }

    if (report.status === 'restored-and-verified') {
        return {
            message:
                'Backup restored successfully. Restored files match the embedded manifest.',
            type: 'success'
        };
    }

    if (report.status === 'empty') {
        return {
            message:
                'Processing completed. The archive contains no reported file entries.',
            type: 'info'
        };
    }

    return {
        message:
            'Processing completed locally. Review the results and available downloads.',
        type: 'success'
    };
}

// ======================================================
// MAIN PROCESSING WORKFLOW
// ======================================================

async function runTool(event) {
    event.preventDefault();

    if (activeJob) {
        return;
    }

    clearResults();

    const job = {
        worker: null,
        timer: null,
        mode
    };

    activeJob = job;

    setBusy(true);

    setStatus('Validating selected files…');

    try {
        if (!window.isSecureContext) {
            throw new Error(
                'Restora requires HTTPS or a localhost connection for secure browser cryptography.'
            );
        }

        if (!globalThis.crypto?.subtle) {
            throw new Error(
                'The Web Crypto API is unavailable in this browser.'
            );
        }

        if (typeof Worker === 'undefined') {
            throw new Error(
                'Your browser does not support Web Workers.'
            );
        }

        const files = collectFiles();
        const password = collectPassword();

        job.timer = setTimeout(() => {
            finishJob(
                job,
                'Processing time limit reached. Try smaller files or archives.',
                'error'
            );
        }, PROCESSING_TIMEOUT);

        const expected = await collectManifest();

        if (!isCurrentJob(job)) {
            return;
        }

        const worker = new Worker(
            './worker.mjs',
            {
                type: 'module'
            }
        );

        job.worker = worker;

        worker.onmessage = ({ data }) => {
            if (!isCurrentJob(job)) {
                return;
            }

            try {
                if (!data || data.ok !== true) {
                    throw new Error(
                        typeof data?.error === 'string'
                            ? data.error
                            : 'The operation failed.'
                    );
                }

                if (data.report?.operation !== job.mode) {
                    throw new Error(
                        'The processing engine returned an unexpected operation result.'
                    );
                }

                renderResult(data);

                const completion =
                    completionMessage(data.report);

                finishJob(
                    job,
                    completion.message,
                    completion.type
                );

            } catch (error) {
                clearResults();

                finishJob(
                    job,

                    error instanceof Error
                        ? error.message
                        : 'Unable to display processing results.',

                    'error'
                );
            }
        };

        worker.onerror = event => {
            event.preventDefault();

            finishJob(
                job,
                'The processing worker failed. Check browser compatibility and reload the application.',
                'error'
            );
        };

        worker.onmessageerror = () => {
            finishJob(
                job,
                'Unable to receive results from the processing worker.',
                'error'
            );
        };

        setStatus(
            'Processing locally in your browser. No files are being uploaded.'
        );

        worker.postMessage({
            mode: job.mode,
            files,
            password,
            expected
        });

        clearPasswords();

    } catch (error) {
        finishJob(
            job,

            error instanceof Error
                ? error.message
                : 'An unexpected application error occurred.',

            'error'
        );
    }
}

// ======================================================
// APPLICATION INITIALIZATION
// ======================================================

function initialize() {
    initializeTools();

    $('form').addEventListener(
        'submit',
        runTool
    );

    $('cancel').addEventListener(
        'click',
        cancelJob
    );

    $('cancel').hidden = true;

    setBusy(false);
}

initialize();