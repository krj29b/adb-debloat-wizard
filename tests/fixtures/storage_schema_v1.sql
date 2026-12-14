PRAGMA foreign_keys = ON;

CREATE TABLE devices (
    device_id TEXT PRIMARY KEY NOT NULL,
    serial_hmac BLOB NOT NULL UNIQUE CHECK(length(serial_hmac) = 32),
    alias TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE audits (
    audit_id TEXT PRIMARY KEY NOT NULL,
    device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    captured_at TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    source TEXT NOT NULL CHECK(source IN ('live','import')),
    import_digest TEXT,
    wizard_version TEXT NOT NULL,
    android_version TEXT,
    build_fingerprint TEXT,
    provider TEXT,
    model TEXT,
    prompt_template_hash TEXT,
    CHECK((source = 'import') = (import_digest IS NOT NULL)),
    UNIQUE(device_id, import_digest)
);

CREATE INDEX audits_by_device_time
    ON audits(device_id, captured_at DESC, audit_id DESC);

CREATE TABLE profiles (
    audit_id TEXT NOT NULL REFERENCES audits(audit_id) ON DELETE CASCADE,
    profile_id INTEGER NOT NULL CHECK(profile_id >= 0),
    coverage TEXT NOT NULL CHECK(coverage IN ('complete','partial','unknown')),
    PRIMARY KEY(audit_id, profile_id)
);

CREATE TABLE packages (
    audit_id TEXT NOT NULL,
    profile_id INTEGER NOT NULL,
    package TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('enabled','disabled','uninstalled','unknown')),
    enabled_override TEXT,
    version_code INTEGER,
    version_name TEXT,
    PRIMARY KEY(audit_id, profile_id, package),
    FOREIGN KEY(audit_id, profile_id)
        REFERENCES profiles(audit_id, profile_id) ON DELETE CASCADE
);

CREATE TABLE findings (
    audit_id TEXT NOT NULL,
    profile_id INTEGER NOT NULL,
    package TEXT NOT NULL,
    category TEXT NOT NULL CHECK(category IN ('safe_to_disable','move_to_shelter','manual_review')),
    risk TEXT NOT NULL,
    reason TEXT,
    PRIMARY KEY(audit_id, profile_id, package, category),
    FOREIGN KEY(audit_id, profile_id, package)
        REFERENCES packages(audit_id, profile_id, package) ON DELETE CASCADE
);

INSERT INTO devices (device_id, serial_hmac, alias, created_at) VALUES
    ('11111111-1111-4111-8111-111111111111', X'0101010101010101010101010101010101010101010101010101010101010101', 'synthetic-pixel', '2026-12-01T10:00:00.000000Z');

INSERT INTO audits (
    audit_id, device_id, captured_at, recorded_at, source, import_digest,
    wizard_version, android_version, build_fingerprint, provider, model, prompt_template_hash
) VALUES
    (
        'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1',
        '11111111-1111-4111-8111-111111111111',
        '2026-12-01T10:00:00.000000Z',
        '2026-12-01T10:00:05.000000Z',
        'live',
        NULL,
        '0.1.0',
        '15',
        'synthetic/device/v1',
        'codex',
        NULL,
        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    ),
    (
        'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2',
        '11111111-1111-4111-8111-111111111111',
        '2026-12-05T10:00:00.000000Z',
        '2026-12-05T10:00:05.000000Z',
        'live',
        NULL,
        '0.1.0',
        '15',
        'synthetic/device/v1',
        'codex',
        NULL,
        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    );

INSERT INTO profiles (audit_id, profile_id, coverage) VALUES
    ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1', 0, 'complete'),
    ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2', 0, 'complete');

INSERT INTO packages (audit_id, profile_id, package, state, enabled_override, version_code, version_name) VALUES
    ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1', 0, 'com.example.telemetry', 'enabled', 'default', 100, '1.0.0'),
    ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1', 0, 'com.example.keep', 'enabled', 'default', 200, '2.0.0'),
    ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2', 0, 'com.example.telemetry', 'disabled', 'disabled-user', 100, '1.0.0'),
    ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2', 0, 'com.example.keep', 'enabled', 'default', 201, '2.0.1');

INSERT INTO findings (audit_id, profile_id, package, category, risk, reason) VALUES
    ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1', 0, 'com.example.telemetry', 'safe_to_disable', 'low', NULL),
    ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2', 0, 'com.example.keep', 'manual_review', 'medium', NULL);

PRAGMA user_version = 1;
