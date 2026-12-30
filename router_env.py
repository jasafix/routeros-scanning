"""Read .router-test.env. Accepts both `KEY=value` and `key : value` lines."""
from __future__ import annotations

from pathlib import Path

_ALIASES = {'router_host': 'host', 'ip': 'host', 'host': 'host', 'router_port': 'port', 'port': 'port',
            'router_user': 'user', 'username': 'user', 'user': 'user',
            'router_password': 'password', 'password': 'password'}


def load(path: str | Path = Path(__file__).resolve().parent.parent / '.router-test.env') -> dict:
    values = {'port': '8291'}
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        for sep in ('=', ':'):
            if sep in line:
                key, value = line.split(sep, 1)
                name = _ALIASES.get(key.strip().lower())
                if name:
                    values[name] = value.strip()
                break
    missing = [k for k in ('host', 'user', 'password') if k not in values]
    if missing:
        raise SystemExit(f'.router-test.env is missing: {missing}')
    return values
