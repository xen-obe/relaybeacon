"""Local POSIX coordination for one trusted, shared policy pathname."""

import errno
import json
import os
import stat
from contextlib import ExitStack, contextmanager
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import local

from .config import ConfigError, loads, require

try:
    import fcntl
except ModuleNotFoundError as exc:
    if exc.name != 'fcntl':
        raise
    fcntl = None


_held = local()
_FIELD = 'outbound_policy.generation'


def _require_posix():
    if fcntl is None:
        raise OSError(errno.ENOSYS, 'Outbound policy requires POSIX file locking')


@contextmanager
def _locked_file(path, exclusive):
    # Never lock the replaceable snapshot itself. Each acquisition opens a
    # distinct description so flock also serializes independent threads.
    _require_posix()
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, 'invalid policy lock')
        fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        try:
            yield fd
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


@contextmanager
def policy_lock(path, *, exclusive=False):
    """Hold through dispatch (shared) or publication (exclusive).

    Support a nested decide() inside a transport's send_permit(). Never
    upgrade a read lock, which would drop the permit or self-deadlock.
    """
    path = Path(path).absolute()
    key = (os.getpid(), path)
    if not hasattr(_held, 'locks'):
        _held.locks = {}
    if key in _held.locks:
        if exclusive and not _held.locks[key]:
            raise OSError(errno.EDEADLK, 'cannot publish inside a send permit')
        yield
        return
    gate = path.with_name(path.name + '.gate.lock')
    dispatch = path.with_name(path.name + '.lock')
    with ExitStack() as permit:
        # Use an exclusive gate for both readers and writers. Shared gate
        # acquisitions could keep overlapping and starve a writer here too.
        # Keep the gate until the dispatch lock is acquired so new readers
        # cannot join the active readers while a writer waits for them to drain.
        with _locked_file(gate, True):
            permit.enter_context(_locked_file(dispatch, exclusive))
        _held.locks[key] = exclusive
        try:
            yield
        finally:
            del _held.locks[key]


def sync_directory(path):
    _require_posix()
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def atomic_write(path, data):
    """Make a private, complete file durable before returning to the caller."""
    _require_posix()
    with NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        try:
            tmp.write(data)
            tmp.flush()
            os.fsync(tmp.fileno())
            os.replace(tmp.name, path)
            sync_directory(path.parent)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def _watermark(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, 'rb') as f:
        require(stat.S_ISREG(os.fstat(fd).st_mode), _FIELD)
        try:
            record = loads(f.read().decode('ascii'))
        except (ValueError, RecursionError):
            raise ConfigError(_FIELD) from None
    require(isinstance(record, dict) and record.keys() == {'generation', 'sha256'}
            and type(record['generation']) is int and record['generation'] > 0
            and isinstance(record['sha256'], str) and len(record['sha256']) == 64
            and all(c in '0123456789abcdef' for c in record['sha256']), _FIELD)
    return record


def check_generation(path, obj, *, observe_only=False):
    """Check a fully validated snapshot while holding the policy lock.

    Readers may share the dispatch lock. Serialize just the compare/update
    here, without holding this second lock for the duration of a send.
    """
    state = path.with_name(path.name + '.generation')
    generation = obj.get('generation')
    with _locked_file(path.with_name(path.name + '.generation.lock'), True) as fd:
        previous = _watermark(state)
        # A nonempty lock file remembers that the watermark is mandatory,
        # even if the data file is accidentally removed across a restart.
        marked = os.fstat(fd).st_size != 0
        require(previous is not None or not marked, _FIELD)
        if generation is None:
            require(previous is None, _FIELD)
            return
        record = {'generation': generation, 'sha256': sha256(canonical(obj)).hexdigest()}
        if previous is not None and generation <= previous['generation']:
            # A publisher can repair a stale live file. Only the replacement
            # must match or advance the floor. Readers always enforce it.
            require(observe_only or record == previous, _FIELD)
        else:
            atomic_write(state, canonical(record))
        if not marked:
            if os.write(fd, b'1') != 1:
                raise OSError(errno.EIO, 'failed to mark policy generation')
            os.fsync(fd)
            sync_directory(path.parent)
