"""
Dump every key and value of each fixture hive with the independent
`regipy` library, as JSON lines. The TypeScript test suite compares its own
output against this dump (tests/fixtures/regipy_dump.json).

Usage: python check_with_regipy.py   (needs `pip install regipy==4.2.0`)
"""
import json
import os

from regipy.registry import RegistryHive

HERE = os.path.dirname(os.path.abspath(__file__))
FILES = ['clean.hiv', 'NTUSER.DAT', 'SYSTEM', 'SOFTWARE', 'SAM']


def dump(path):
    hive = RegistryHive(path)
    out = []
    for entry in hive.recurse_subkeys(as_json=False):
        # regipy paths start with "\\"; strip the leading separator
        p = entry.path.lstrip('\\')
        vals = []
        for v in entry.values or []:
            vals.append({'name': '' if v.name == '(default)' else v.name, 'type': v.value_type})
        out.append({'path': p, 'ts': entry.timestamp.strftime('%Y-%m-%d %H:%M:%S') if hasattr(entry.timestamp, 'strftime') else str(entry.timestamp), 'values': sorted(vals, key=lambda x: x['name'].lower())})
    return out


def main():
    result = {f: dump(os.path.join(HERE, f)) for f in FILES}
    with open(os.path.join(HERE, 'regipy_dump.json'), 'w') as fh:
        json.dump(result, fh, indent=1, sort_keys=True)
    for f, keys in result.items():
        print(f, len(keys), 'keys')


if __name__ == '__main__':
    main()
