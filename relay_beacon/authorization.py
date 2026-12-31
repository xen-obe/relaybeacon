"""Validate and publish versioned authorizations for Responses forwarding."""

import os
import sqlite3
import stat
from contextlib import closing
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

from .config import ConfigError, normalize, require, valid_id
from .send_permit import atomic_write, canonical, policy_lock


SCHEMA_VERSION = 1
FORWARD_RESPONSES = 'forward_responses'
COMMON = {
    'schema_version', 'grant_id', 'revision', 'state', 'site_id',
    'endpoint', 'api_key_env', 'action',
}
ACTIVE = {'policy_source', 'verified_at', 'valid_from', 'expires_at', 'model_map'}
POLICY_ENV = 'RELAY_AUTHORIZATION_POLICY'


@dataclass(frozen=True)
class GrantRevision:
    schema_version: int
    grant_id: str
    revision: int
    state: str
    site_id: str
    endpoint: str
    api_key_env: str
    action: str
    policy_source: str | None = None
    verified_at: datetime | None = None
    valid_from: datetime | None = None
    expires_at: datetime | None = None
    model_map: tuple[tuple[str, str], ...] = ()
    _policy_path: Path | None = field(default=None, repr=False)
    _previous_digest: bytes = field(default=b'', repr=False)

    @property
    def ref(self):
        return self.grant_id, self.revision

    def matches(self, site_id, endpoint, api_key_env):
        return (self.site_id, self.endpoint, self.api_key_env) == (
            site_id, endpoint, api_key_env,
        )

    def active_at(self, now, *, policy_path=None):
        """Check the grant at the given time and recheck its published head.

        An unavailable store raises ConfigError so the policy can report an
        operational failure. Dispatch must also hold the policy permit.
        """
        if (self.state != 'active' or now.utcoffset() is None
                or not self.valid_from <= now < self.expires_at):
            return False
        try:
            path = self._policy_path
            if policy_path is not None:
                policy_path = Path(policy_path).absolute()
                if path is not None and path != policy_path:
                    return False
                path = policy_path
            if path is None:
                return True
            return _published(path, self, required=self._policy_path is not None)
        except (OSError, sqlite3.Error, ValueError, OverflowError):
            raise ConfigError('authorization') from None

    def _head(self):
        # Hash normalized, validated fields, including the entire history prefix.
        values = {name: getattr(self, name) for name in COMMON | ACTIVE}
        for name in ('verified_at', 'valid_from', 'expires_at'):
            if values[name] is not None:
                values[name] = values[name].isoformat()
        digest = sha256(self._previous_digest + canonical(values)).digest()
        return self.revision, self.state, digest


def _timestamp(value):
    require(isinstance(value, str), 'authorization')
    stamp = datetime.fromisoformat(value)
    require(stamp.utcoffset() is not None, 'authorization')
    return stamp.astimezone(timezone.utc)


def _revision(record, keys, now):
    require(isinstance(record, dict), 'authorization')
    state = record.get('state')
    require(state in ('active', 'suspended', 'revoked'), 'authorization')
    fields = COMMON | ACTIVE if state == 'active' else COMMON
    require(record.keys() == fields, 'authorization')
    require(
        type(record['schema_version']) is int
        and record['schema_version'] == SCHEMA_VERSION
        and type(record['revision']) is int
        and record['revision'] > 0
        and record['action'] == FORWARD_RESPONSES,
        'authorization',
    )
    for field in fields - {'schema_version', 'revision', 'model_map'}:
        require(valid_id(record[field], keys), 'authorization')
    require(normalize(record['endpoint'], 'authorization') == record['endpoint'],
            'authorization')
    if state != 'active':
        return GrantRevision(**record)

    verified_at, valid_from, expires_at = (
        _timestamp(record[field])
        for field in ('verified_at', 'valid_from', 'expires_at')
    )
    require(verified_at <= now and verified_at <= valid_from < expires_at,
            'authorization')

    mapping = record['model_map']
    require(isinstance(mapping, dict) and mapping and all(
        valid_id(value, keys) and '*' not in value
        for pair in mapping.items()
        for value in pair
    ), 'authorization')

    return GrantRevision(**(record | dict(
        verified_at=verified_at,
        valid_from=valid_from,
        expires_at=expires_at,
        model_map=tuple(sorted(mapping.items())),
    )))


def _series(history, keys, now):
    require(isinstance(history, list) and history, 'authorization')
    series = []
    for number, record in enumerate(history, 1):
        grant = _revision(record, keys, now)
        require(grant.revision == number, 'authorization')
        if series:
            previous = series[-1]
            require(
                grant.grant_id == previous.grant_id
                and grant.site_id == previous.site_id
                and previous.state != 'revoked',
                'authorization',
            )
            grant = replace(grant, _previous_digest=previous._head()[2])
        series.append(grant)
    return series


def current_grant(history, keys, now, *, policy_path=None):
    """Parse without publishing. Keep the ID for registry duplicate checks."""
    try:
        grant = _series(history, keys, now)[-1]
        if policy_path is None:
            policy_path = os.getenv(POLICY_ENV)
        if policy_path is None:
            return grant
        require(bool(policy_path), 'authorization')
        return replace(grant, _policy_path=Path(policy_path).absolute())
    except (OSError, ValueError, OverflowError):
        return None


def _store(path):
    return (path.with_name(path.name + '.grants.sqlite3'),
            path.with_name(path.name + '.grants.required'))


def _exists(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    require(stat.S_ISREG(info.st_mode), 'authorization')
    return True


def _read_head(db, grant_id):
    return db.execute('SELECT revision, state, digest FROM grants WHERE grant_id = ?',
                      (grant_id,)).fetchone()


def _published(path, grant, *, required):
    store, marker = _store(path)
    with policy_lock(path):
        initialized, has_store = _exists(marker), _exists(store)
        if not initialized and not has_store and not required:
            # Only policies that never opted in may use configuration alone.
            return True
        require(initialized and has_store, 'authorization')
        with closing(sqlite3.connect(store.as_uri() + '?mode=ro', uri=True)) as db:
            return _read_head(db, grant.grant_id) == grant._head()


def publish_grant(policy_path, history, keys, now):
    """Atomically publish one complete series, including suspension or revocation.

    Use the same trusted local path as OutboundPolicy. Only an exact replay or
    an extension of the committed history is accepted. Errors propagate to the
    publisher, so a failed revocation cannot be mistaken for success.
    """
    require(bool(policy_path), 'authorization')
    path = Path(policy_path).absolute()
    series = _series(history, keys, now)
    grant = series[-1]
    store, marker = _store(path)
    with policy_lock(path, exclusive=True):
        initialized = _exists(marker)
        if not _exists(store):
            require(not initialized, 'authorization')
            store.touch(mode=0o600, exist_ok=False)
        with closing(sqlite3.connect(store.as_uri() + '?mode=rw', uri=True,
                                     isolation_level=None)) as db, db:
            db.execute('PRAGMA synchronous=FULL')
            if not initialized:
                # Finish durable setup before the first publication. A crash
                # during setup leaves no usable grant and permits a retry.
                db.execute('CREATE TABLE IF NOT EXISTS grants ('
                           'grant_id TEXT PRIMARY KEY, revision INTEGER NOT NULL, '
                           'state TEXT NOT NULL, digest BLOB NOT NULL)')
                atomic_write(marker, b'1')
            db.execute('BEGIN IMMEDIATE')
            old = _read_head(db, grant.grant_id)
            if old is not None:
                revision = old[0]
                require(type(revision) is int and 1 <= revision <= grant.revision
                        and old == series[revision - 1]._head(), 'authorization')
            if old is None or old[0] < grant.revision:
                db.execute('INSERT OR REPLACE INTO grants (grant_id, revision, state, digest) '
                           'VALUES (?, ?, ?, ?)',
                           (grant.grant_id, *grant._head()))
    return replace(grant, _policy_path=path)
