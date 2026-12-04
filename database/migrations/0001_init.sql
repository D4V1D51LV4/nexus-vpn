-- NEXUS VPN — esquema inicial (SQL portátil: PostgreSQL e SQLite).
-- Datas são BIGINT em segundos Unix (UTC).

CREATE TABLE users (
    id                TEXT PRIMARY KEY,
    email             TEXT NOT NULL UNIQUE,
    name              TEXT NOT NULL,
    password_hash     TEXT NOT NULL,
    is_admin          BOOLEAN NOT NULL DEFAULT FALSE,
    mfa_secret        TEXT NOT NULL DEFAULT '',
    mfa_enabled       BOOLEAN NOT NULL DEFAULT FALSE,
    mfa_last_counter  BIGINT NOT NULL DEFAULT 0,
    disabled          BOOLEAN NOT NULL DEFAULT FALSE,
    failed_logins     INTEGER NOT NULL DEFAULT 0,
    locked_until      BIGINT NOT NULL DEFAULT 0,
    created_at        BIGINT NOT NULL,
    last_login_at     BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE sessions (
    id                 TEXT PRIMARY KEY,
    user_id            TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    access_hash        TEXT NOT NULL UNIQUE,
    refresh_hash       TEXT NOT NULL UNIQUE,
    prev_refresh_hash  TEXT NOT NULL DEFAULT '',
    access_expires     BIGINT NOT NULL,
    refresh_expires    BIGINT NOT NULL,
    created_at         BIGINT NOT NULL,
    user_agent         TEXT NOT NULL DEFAULT '',
    ip                 TEXT NOT NULL DEFAULT '',
    revoked            BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX sessions_user ON sessions(user_id);
CREATE INDEX sessions_prev ON sessions(prev_refresh_hash);

CREATE TABLE devices (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    os              TEXT NOT NULL DEFAULT '',
    client_version  TEXT NOT NULL DEFAULT '',
    wg_pubkey       TEXT NOT NULL UNIQUE,
    disco_pubkey    TEXT NOT NULL,
    token_hash      TEXT NOT NULL UNIQUE,
    blocked         BOOLEAN NOT NULL DEFAULT FALSE,
    revoked         BOOLEAN NOT NULL DEFAULT FALSE,
    created_at      BIGINT NOT NULL,
    last_seen       BIGINT NOT NULL DEFAULT 0,
    endpoints       TEXT NOT NULL DEFAULT '[]',
    home_relay      TEXT NOT NULL DEFAULT '',
    stats           TEXT NOT NULL DEFAULT ''
);
CREATE INDEX devices_user ON devices(user_id);

CREATE TABLE networks (
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL,
    description       TEXT NOT NULL DEFAULT '',
    cidr              TEXT NOT NULL UNIQUE,
    owner_id          TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    lan_discovery     BOOLEAN NOT NULL DEFAULT FALSE,
    lan_ports         TEXT NOT NULL DEFAULT '[]',
    require_approval  BOOLEAN NOT NULL DEFAULT FALSE,
    disabled          BOOLEAN NOT NULL DEFAULT FALSE,
    created_at        BIGINT NOT NULL
);

CREATE TABLE network_users (
    network_id  TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role        TEXT NOT NULL,
    PRIMARY KEY (network_id, user_id)
);

CREATE TABLE network_devices (
    network_id  TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    device_id   TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    ip          TEXT NOT NULL,
    status      TEXT NOT NULL,
    joined_at   BIGINT NOT NULL,
    PRIMARY KEY (network_id, device_id),
    UNIQUE (network_id, ip)
);
CREATE INDEX network_devices_device ON network_devices(device_id);

CREATE TABLE invites (
    id                TEXT PRIMARY KEY,
    network_id        TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    code_hash         TEXT NOT NULL UNIQUE,
    prefix            TEXT NOT NULL,
    max_uses          INTEGER NOT NULL DEFAULT 0,
    uses              INTEGER NOT NULL DEFAULT 0,
    expires_at        BIGINT NOT NULL,
    revoked           BOOLEAN NOT NULL DEFAULT FALSE,
    require_approval  BOOLEAN NOT NULL DEFAULT FALSE,
    created_by        TEXT NOT NULL,
    created_at        BIGINT NOT NULL
);

CREATE TABLE recovery_tokens (
    token_hash  TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at  BIGINT NOT NULL,
    used        BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE audit_log (
    id        TEXT PRIMARY KEY,
    at        BIGINT NOT NULL,
    actor_id  TEXT NOT NULL DEFAULT '',
    action    TEXT NOT NULL,
    target    TEXT NOT NULL DEFAULT '',
    detail    TEXT NOT NULL DEFAULT '',
    ip        TEXT NOT NULL DEFAULT ''
);
CREATE INDEX audit_at ON audit_log(at);
