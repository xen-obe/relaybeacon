"""Shared local policy for all upstream requests."""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from threading import Lock

from .config import ConfigError, host_identity, loads, normalize, protected_hosts, require, valid_id
from .send_permit import atomic_write, canonical, check_generation, policy_lock, sync_directory


def _time(value):
    result = datetime.fromisoformat(value)
    if result.utcoffset() != timezone.utc.utcoffset(None):
        raise ValueError
    return result


def _model(value):
    return valid_id(value, ()) and '*' not in value


@dataclass(frozen=True)
class Decision:
    allow_catalog: bool = False
    allow_post: bool = False
    allow_forward: bool = False
    reason: str = 'policy_denied'


class OutboundPolicy:
    def __init__(self, path=None, *, sites=()):
        self.path = Path(path).absolute() if path is not None else None
        sites = tuple(sites)
        self.blocked_hosts = frozenset(protected_hosts(sites))
        self.configured_hosts = {site['name']: host_identity(site['endpoint']) for site in sites}
        self.paused_hosts = set()
        self._lock = Lock()

    def _parse(self, data):
        field = 'outbound_policy'
        try:
            obj = loads(data)
        except (ValueError, RecursionError):
            raise ConfigError(field) from None
        require(isinstance(obj, dict) and {'version', 'sites'} <= obj.keys()
                <= {'version', 'generation', 'sites'}
                and type(obj['version']) is int and obj['version'] == 1
                and isinstance(obj['sites'], list), field)
        generation = obj.get('generation')
        require('generation' not in obj or (type(generation) is int and generation > 0), field)

        rules, blocked = {}, set()
        for rule in obj['sites']:
            field = 'outbound_policy.sites'
            require(isinstance(rule, dict), field)
            common = {'name', 'endpoint', 'channel'}
            active = {'api_key_env', 'reference', 'valid_from', 'expires_at', 'allow_catalog'}
            channel = rule.get('channel')
            require(channel in ('A', 'B') and valid_id(rule.get('name'), ()), field)
            name = rule['name']
            require(name not in rules, field)
            endpoint = normalize(rule.get('endpoint'), field)
            if channel == 'B':
                require(rule.keys() == common, field)
                blocked.add(host_identity(endpoint))
                if name in self.configured_hosts:
                    blocked.add(self.configured_hosts[name])
                rules[name] = (endpoint, rule, None, None)
                continue
            require(common | active <= rule.keys() <= common | active | {'post', 'forward'}
                    and valid_id(rule.get('api_key_env'), ()) and valid_id(rule.get('reference'), ())
                    and type(rule.get('allow_catalog')) is bool, field)
            try:
                start = _time(rule['valid_from'])
                end = _time(rule['expires_at'])
            except (ValueError, TypeError, OverflowError):
                raise ConfigError(field) from None
            require(start < end, field)
            if 'post' in rule:
                post = rule['post']
                require(isinstance(post, dict) and post.keys() == {'kind', 'model'}
                        and post['kind'] in ('chat', 'responses') and _model(post['model']), field)
            if 'forward' in rule:
                mapping = rule['forward']
                require(isinstance(mapping, dict) and mapping and all(
                    _model(k) and _model(v) for k, v in mapping.items()), field)
            rules[name] = (endpoint, rule, start, end)

        return obj, rules, blocked

    def _load(self):
        with self.path.open(encoding='utf-8') as f:
            try:
                data = f.read()
            except UnicodeDecodeError:
                raise ConfigError('outbound_policy') from None
        return self._parse(data)

    def _read(self):
        obj, rules, blocked = self._load()
        check_generation(self.path, obj)
        return rules, blocked

    def publish(self, snapshot):
        """Publish a versioned policy through the same writer gate as grants."""
        require(self.path is not None and isinstance(snapshot, dict), 'outbound_policy')
        data = canonical(snapshot)
        obj, _, _ = self._parse(data)
        require('generation' in obj, 'outbound_policy.generation')
        with policy_lock(self.path, exclusive=True):
            # Account for a manually installed version even before any reader
            # has seen it. A broken live file may be repaired, but the stored
            # floor must still validate independently for the replacement.
            try:
                current, _, _ = self._load()
            except (FileNotFoundError, ConfigError):
                current = None
            if current is not None and 'generation' in current:
                check_generation(self.path, current, observe_only=True)
            # Persist the floor first. An interrupted publish can only deny
            # the old file until this same snapshot or a newer one is installed.
            check_generation(self.path, obj)
            atomic_write(self.path, data)

    @contextmanager
    def send_permit(self, site=None, **targets):
        """Serialize the final decision and dispatch with policy publication.

        Without a binding, recheck policy inside the context. With a binding,
        check the returned Decision's action. Keep the final credential check
        and the transport call inside the context in either case.
        """
        if self.path is None:
            raise OSError('no outbound policy')
        if site is None and targets:
            raise TypeError('send targets require a site binding')
        with policy_lock(self.path):
            yield self.decide(site, **targets) if site is not None else None

    def _pause_file(self, host):
        return self.path.with_name(self.path.name + '.paused') / sha256(host.encode('ascii')).hexdigest()

    def pause(self, site):
        """Persist the host block, then wait for existing send permits to drain."""
        host = host_identity(site['endpoint'])
        # Stop local approvals even if publishing the marker fails.
        with self._lock:
            self.paused_hosts.add(host)
        if self.path is not None:
            # The marker only denies access. Publish it before waiting so
            # final checks can see it even if the barrier is interrupted.
            marker = self._pause_file(host)
            marker.parent.mkdir(mode=0o700, exist_ok=True)
            atomic_write(marker, b'')
            sync_directory(self.path.parent)
            # A permit that already passed its final check can still send.
            # Use the same writer gate as publication before reporting success.
            with policy_lock(self.path, exclusive=True):
                pass

    def _paused(self, host):
        with self._lock:
            if host in self.paused_hosts:
                return True
        try:
            self._pause_file(host).lstat()
        except FileNotFoundError:
            return False
        return True

    def validate(self):
        if self.path is not None:
            with policy_lock(self.path):
                self._read()

    def decide(self, site, *, post_kind=None, post_model=None, logical_model=None,
               actual_model=None, forward_grant=None, clock=None):
        if self.path is None:
            return Decision(reason='policy_unknown')
        host = host_identity(site['endpoint'])
        try:
            with policy_lock(self.path):
                if (host in self.blocked_hosts or host in protected_hosts((site,))
                        or self._paused(host)):
                    return Decision(reason='host_blocked')
                rules, blocked = self._read()
                if host in blocked:
                    return Decision(reason='host_blocked')
                binding = rules.get(site['name'])
                if binding is None:
                    return Decision(reason='policy_unknown')
                endpoint, rule, start, end = binding
                now = (datetime.now if clock is None else clock)(timezone.utc)
                if (rule['channel'] != 'A' or endpoint != site['endpoint']
                        or rule['api_key_env'] != site['api_key_env'] or not start <= now < end):
                    return Decision()
                catalog = site.get('probe') == 'models' and rule['allow_catalog']
                configured_post = site.get('post')
                target = {'kind': post_kind, 'model': post_model}
                post = (catalog and configured_post is not None
                        and all(configured_post.get(k) == v for k, v in target.items())
                        and rule.get('post') == target)
                forward = (forward_grant is not None and _model(logical_model)
                           and _model(actual_model)
                           and forward_grant.matches(site['name'], endpoint, site['api_key_env'])
                           and forward_grant.active_at(now, policy_path=self.path)
                           and (logical_model, actual_model) in forward_grant.model_map
                           and rule.get('forward', {}).get(logical_model) == actual_model)
                return Decision(catalog, post, forward, 'allowed' if catalog or post or forward
                                else 'action_denied')
        except (OSError, ValueError, RecursionError):
            return Decision(reason='policy_unavailable')

    def allows(self, site, kind):
        """Probe eligibility. Hold send_permit() across the final check and open()."""
        if kind == 'models':
            decision = self.decide(site)
            allowed = decision.allow_catalog
        elif kind in ('chat', 'responses'):
            model = site.get('post', {}).get('model')
            decision = self.decide(site, post_kind=kind, post_model=model)
            allowed = decision.allow_post
        else:
            return False
        if decision.reason == 'policy_unavailable':
            raise ConfigError('outbound_policy')
        return allowed


# Keep the Beacon adapter's existing import while sharing its implementation.
ProbePolicy = OutboundPolicy
