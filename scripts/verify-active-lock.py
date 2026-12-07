#!/usr/bin/env python3
"""C15: inventory every active workspace registry dependency, not just the C02 probe."""
from pathlib import Path
import json
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
def verify(lock_path, inventory_path):
    lock = tomllib.loads(Path(lock_path).read_text(encoding='utf-8'))
    inventory = json.loads(Path(inventory_path).read_text(encoding='utf-8'))
    pinned = {(x['name'], x['version']): x['sha256'] for x in inventory['crates']}
    seen = set()
    local = set()
    for pkg in lock['package']:
        name, version = pkg['name'], pkg['version']
        if 'source' not in pkg:
            if name not in {'cipherlint-cli','cipherlint-core','cipherlint-parsers','cipherlint-rules','cipherlint-output'} or name in local or version != '0.1.0':
                raise ValueError('unapproved local workspace package: ' + name)
            local.add(name)
            continue
        key = (name, version)
        if key in seen or pkg['source'] != 'registry+https://github.com/rust-lang/crates.io-index' or key not in pinned or pkg.get('checksum') != pinned[key]:
            raise ValueError('active dependency not inventoried: ' + name)
        seen.add(key)
    if local != {'cipherlint-cli','cipherlint-core','cipherlint-parsers','cipherlint-rules','cipherlint-output'}:
        raise ValueError('workspace package inventory mismatch')
    if seen != set(pinned):
        raise ValueError('active registry inventory mismatch')
    return len(seen)

if __name__ == '__main__':
    try:
        if len(sys.argv) not in (1,3):
            raise ValueError('expected lock and inventory paths')
        count=verify(*(sys.argv[1:] or [ROOT/'Cargo.lock', ROOT/'docs/engineering/toolchain-lock.json']))
        print('C15_ACTIVE_LOCK_VERIFIED '+str(count))
    except (ValueError, OSError, KeyError, TypeError) as exc:
        print('ACTIVE LOCK FAILED: '+str(exc), file=sys.stderr)
        sys.exit(1)
