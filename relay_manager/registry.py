import os
import re

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from types import MappingProxyType
from urllib.parse import quote

from relay_beacon.authorization import GrantRevision, current_grant
from relay_beacon.config import (
    host_identity,
    integer,
    protected_hosts,
    require,
    valid_id,
    validate,
)
from relay_beacon.policy import Decision, OutboundPolicy
from relay_beacon.store import database, fetch, transaction


@dataclass(frozen=True)
class Provider:
    name: str
    endpoint: str
    env: str
    models: Mapping[str, str]
    limit: int
    grant: GrantRevision | None = None
    outbound: OutboundPolicy | None = None
    policy: str = 'standard'

    def binding(self):
        return dict(name=self.name, endpoint=self.endpoint, api_key_env=self.env,
                    policy=self.policy)

    def forwarding_decision(self, logical, actual=None):
        if self.outbound is None:
            return Decision(reason='policy_unknown')
        mapped = self.models.get(logical)
        if actual is None:
            actual = mapped
        return self.outbound.decide(self.binding(), logical_model=logical, actual_model=actual,
                                    forward_grant=self.grant if actual == mapped else None,
                                    clock=datetime.now)

    @property
    def access_mode(self):
        return (
            'proxy_enabled' if any(self.forwarding_decision(m).allow_forward for m in self.models)
            else 'monitor_only'
        )

    @property
    def tag(self):
        return quote(self.name, safe='')

    @property
    def profile(self):
        return 'relay-' + self.name


@dataclass(frozen=True)
class Registry:
    sites: tuple[Provider, ...]
    token_env: str | None
    port: int
    global_limit: int
    max_body_bytes: int
    timeout_seconds: int
    failure_threshold: int
    cooldown_seconds: int

    @property
    def client_env(self):
        if self.token_env:
            return self.token_env

        used = {
            s.env.upper()
            for s in self.sites
        }

        name = 'RELAY_LOCAL_PLACEHOLDER'

        while name in used:
            name += '_'

        return name

    def check_public(self, keys):
        require(
            valid_id(self.client_env, keys),
            'local_token_env',
        )

        for site in self.sites:
            for value in (
                site.name,
                site.endpoint,
                site.env,
                site.tag,
                site.profile,
                *site.models,
                *site.models.values(),
            ):
                require(
                    valid_id(value, keys),
                    'provider',
                )

    def matching(self, model, tag=None):
        return [
            s for s in self.sites
            if model in s.models
            and (tag is None or tag == s.tag)
        ]

    def candidates(self, model, tag=None):
        return self.selection(model, tag)[0]

    def selection(self, model, tag=None):
        candidates = []
        unavailable = False
        for site in self.matching(model, tag):
            decision = site.forwarding_decision(model)
            if decision.allow_forward:
                candidates.append(site)
            elif decision.reason == 'policy_unavailable':
                unavailable = True
        return candidates, unavailable


def secret(env):
    value = os.getenv(env, '')

    return (
        value
        if value
        and value.isascii()
        and value.isprintable()
        and ' ' not in value
        else None
    )


def permitted(rule, site, keys, grant):
    protocols = rule.get('allowed_protocols')
    allowed = rule.get('allowed_models')
    mapping = rule.get('model_map')

    if not (
        rule.get('access_mode') == 'proxy_enabled'
        and rule.get('forwarding_allowed') is True
        and rule.get('endpoint') == site['endpoint']
        and grant is not None
        and grant.matches(site['name'], site['endpoint'], site['api_key_env'])
        and isinstance(protocols, list)
        and 'responses' in protocols
        and all(valid_id(x, keys) for x in protocols)
        and isinstance(allowed, list)
        and allowed
        and all(
            valid_id(x, keys) and '*' not in x
            for x in allowed
        )
        and isinstance(mapping, dict)
    ):
        return {}

    return {
        k: v for k, v in grant.model_map
        if mapping.get(k) == v and v in allowed
    }


def registry(beacon, opts, *, policy_path=None):
    sites, keys, _, _ = validate(beacon)
    outbound = OutboundPolicy(policy_path, sites=sites)

    bounds = {
        'port': (8765, 65535),
        'global_limit': (8, 256),
        'max_body_bytes': (2**20, 16 * 2**20),
        'timeout_seconds': (60, 600),
        'failure_threshold': (3, 100),
        'cooldown_seconds': (30, 86400),
    }

    require(
        isinstance(opts, dict)
        and set(opts) <= set(bounds) | {
            'providers',
            'local_token_env',
        },
        'manager',
    )

    settings = {
        k: integer(
            opts.get(k, default),
            1,
            high,
            k,
        )
        for k, (default, high) in bounds.items()
    }

    token = opts.get('local_token_env')

    if 'local_token_env' in opts:
        require(
            isinstance(token, str)
            and re.fullmatch(
                '[A-Za-z_][A-Za-z_0-9]*',
                token,
            )
            and token.upper() not in {
                s['api_key_env'].upper()
                for s in sites
            },
            'local_token_env',
        )

        keys.append(os.getenv(token, ''))

    # Recheck public configuration after adding the local token.
    for i, site in enumerate(sites):
        for field in (
            'name',
            'base_url',
            'endpoint',
            'api_key_env',
        ):
            require(
                valid_id(site[field], keys),
                f'sites[{i}].{field}',
            )

    rules = opts.get('providers', {})

    require(
        isinstance(rules, dict)
        and set(rules) <= {
            s['name'] for s in sites
        },
        'providers',
    )

    blocked = protected_hosts(sites)
    now = datetime.now(timezone.utc)
    parsed = []

    for s in sites:
        rule = rules.get(s['name'], {})

        require(
            isinstance(rule, dict)
            and set(rule) <= {
                'access_mode',
                'forwarding_allowed',
                'allowed_protocols',
                'allowed_models',
                'authorization',
                'policy_source',
                'verified_at',
                'endpoint',
                'model_map',
                'concurrency',
            },
            'provider',
        )

        limit = integer(
            rule.get('concurrency', 1),
            1,
            256,
            'concurrency',
        )

        grant = current_grant(rule.get('authorization'), keys, now)
        parsed.append((s, rule, limit, grant))

    series = Counter(grant.grant_id for _, _, _, grant in parsed if grant is not None)
    result = []
    for s, rule, limit, grant in parsed:
        if grant is not None and series[grant.grant_id] != 1:
            grant = None

        host = host_identity(s['endpoint'])

        models = (
            {}
            if host in blocked
            else permitted(rule, s, keys, grant)
        )

        result.append(
            Provider(
                s['name'],
                s['endpoint'],
                s['api_key_env'],
                MappingProxyType(models),
                limit,
                grant,
                outbound,
                s['policy'],
            )
        )

    reg = Registry(
        tuple(result),
        token,
        **settings,
    )

    reg.check_public(keys)

    return reg


def recommend(reg, model, path):
    now = datetime.now(timezone.utc)
    choices = []

    with database(path, False) as db, transaction(db):
        for site in reg.candidates(model):
            if not secret(site.env):
                continue

            ref = dict(
                name=site.name,
                endpoint=site.endpoint,
            )

            rows = fetch(db, ref)
            rank = 1

            if rows:
                row = rows[0]

                age = (
                    now - datetime.fromisoformat(row['time'])
                ).total_seconds()

                if 0 <= age <= 900:
                    if (
                        row['health'] == 'down'
                        or row['models'] is None
                        or site.models[model] not in row['models']
                    ):
                        continue

                    rank = (
                        0
                        if row['health'] == 'healthy'
                        else 2
                    )

            choices.append((rank, site))

    return (
        min(choices, key=lambda x: x[0])[1]
        if choices
        else None
    )
