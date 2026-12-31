import json
import math
import os
import re

from ipaddress import IPv4Address, IPv6Address
from urllib.parse import urlsplit


class ConfigError(ValueError):
    pass


def require(ok, path):
    if not ok:
        raise ConfigError(path)


def unique_object(pairs):
    obj = {}

    for key, value in pairs:
        if key in obj:
            raise ValueError

        obj[key] = value

    return obj


def finite(value):
    number = float(value)

    if not math.isfinite(number):
        raise ValueError

    return number


def loads(text):
    return json.loads(
        text,
        object_pairs_hook=unique_object,
        parse_float=finite,
        parse_constant=finite,
    )


def contains_key(text, keys):
    return any(
        k in text
        for k in keys
        if k.strip()
    )


def valid_id(value, keys):
    return (
        isinstance(value, str)
        and bool(value)
        and value == value.strip()
        and value.isprintable()
        and not contains_key(value, keys)
    )


def host_identity(endpoint):
    """Return the host identity used for host-wide protection."""
    host = urlsplit(endpoint).hostname

    if ':' in host:
        address = IPv6Address(host)
        return str(address.ipv4_mapped or address)

    return host.lower()


def protected_hosts(sites):
    """Share the same host protection rules across both channels."""
    blocked = set()

    for site in sites:
        host = host_identity(site['endpoint'])

        if site['policy'] != 'standard' or any(
            'pirten' in x.casefold()
            for x in (
                host,
                site['name'],
                site['api_key_env'],
            )
        ):
            blocked.add(host)

    return blocked


def normalize(url, path):
    require(
        isinstance(url, str)
        and url.isascii()
        and url.isprintable()
        and not any(c in url for c in ' ?#\\@%'),
        path,
    )

    try:
        u = urlsplit(url)
        host, port = u.hostname, u.port

        if host and ':' in host:
            IPv6Address(host)
        elif host and all(
            re.fullmatch(r'[0-9]+|0x[0-9a-f]+', label)
            for label in host.split('.')
        ):
            # Require canonical IPv4 so legacy numeric aliases cannot evade protection.
            IPv4Address(host)

    except ValueError:
        raise ConfigError(path) from None

    require(
        u.scheme == 'https'
        and host
        and port != 0
        and u.path in ('', '/', '/v1', '/v1/'),
        path,
    )

    authority = f'[{host}]' if ':' in host else host

    require(
        u.netloc.lower()
        == authority + (f':{port}' if port else ''),
        path,
    )

    if ':' not in host:
        require(
            len(host) <= 253
            and all(
                re.fullmatch(
                    r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',
                    label,
                )
                for label in host.split('.')
            ),
            path,
        )

    return (
        'https://'
        + authority
        + (f':{port}' if port and port != 443 else '')
        + '/v1'
    )


def integer(value, low, high, path):
    require(
        type(value) is int
        and low <= value <= high,
        path,
    )

    return value


def post_options(obj, path, keys):
    require(
        isinstance(obj, dict)
        and set(obj) <= {
            'kind',
            'model',
            'max_per_hour',
            'max_per_day',
            'on_change_only',
        },
        path,
    )

    opt = dict(
        max_per_hour=1,
        max_per_day=6,
        on_change_only=False,
    ) | obj

    require(
        opt.get('kind') in ('chat', 'responses'),
        path + '.kind',
    )

    require(
        valid_id(opt.get('model'), keys),
        path + '.model',
    )

    for field in ('max_per_hour', 'max_per_day'):
        integer(
            opt[field],
            1,
            86400,
            path + '.' + field,
        )

    require(
        type(opt['on_change_only']) is bool,
        path + '.on_change_only',
    )

    return opt


def validate(cfg):
    require(
        isinstance(cfg, dict)
        and set(cfg) <= {
            'sites',
            'retention_days',
            'alert_cooldown_seconds',
        },
        '$',
    )

    days = integer(
        cfg.get('retention_days', 90),
        1,
        36500,
        'retention_days',
    )

    cooldown = integer(
        cfg.get('alert_cooldown_seconds', 0),
        0,
        31536000,
        'alert_cooldown_seconds',
    )

    sites = cfg.get('sites')

    require(
        isinstance(sites, list) and sites,
        'sites',
    )

    seen = set()
    result = []

    for i, s in enumerate(sites):
        p = f'sites[{i}]'

        require(
            isinstance(s, dict)
            and set(s) <= {
                'name',
                'base_url',
                'api_key_env',
                'probe',
                'policy',
                'post',
                'required_models',
            },
            p,
        )

        name = s.get('name')

        require(
            isinstance(name, str)
            and re.fullmatch(r'\w[\w.-]{0,63}', name)
            and name not in seen,
            p + '.name',
        )

        seen.add(name)

        env = s.get('api_key_env')

        require(
            isinstance(env, str)
            and re.fullmatch(
                '[A-Za-z_][A-Za-z0-9_]*',
                env,
            ),
            p + '.api_key_env',
        )

        endpoint = normalize(
            s.get('base_url'),
            p + '.base_url',
        )

        site = dict(
            probe='none',
            policy='standard',
            required_models=[],
        ) | s

        site['endpoint'] = endpoint

        require(
            site['probe'] in ('none', 'models'),
            p + '.probe',
        )

        require(
            site['policy'] in (
                'standard',
                'interactive_only',
                'pirten',
            ),
            p + '.policy',
        )

        result.append(site)

    blocked = protected_hosts(result)

    keys = [
        os.getenv(s['api_key_env'], '')
        for s in result
    ]

    for i, s in enumerate(result):
        p = f'sites[{i}]'

        if host_identity(s['endpoint']) in blocked:
            require(
                s['probe'] == 'none',
                p + '.probe',
            )

        for field in (
            'name',
            'base_url',
            'endpoint',
            'api_key_env',
        ):
            require(
                valid_id(s[field], keys),
                p + '.' + field,
            )

        require(
            isinstance(s['required_models'], list),
            p + '.required_models',
        )

        for j, mid in enumerate(s['required_models']):
            require(
                valid_id(mid, keys),
                f'{p}.required_models[{j}]',
            )

        if 'post' in s:
            require(
                s['probe'] == 'models',
                p + '.post',
            )

            s['post'] = post_options(
                s['post'],
                p + '.post',
                keys,
            )

    return result, keys, days, cooldown
