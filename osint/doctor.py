"""Local configuration check; does not contact providers or print credentials."""
import importlib.metadata
import json
import os
from pathlib import Path
import sys
import tempfile

from .catalog import ACTIVE_SOURCES as REGISTRY
from .credentials import status


def main():
    dependencies = {name: importlib.metadata.version(name) for name in ('requests', 'tldextract')}
    output = Path(__file__).resolve().parent.parent / 'investigations'
    output.mkdir(exist_ok=True)
    try:
        with tempfile.TemporaryFile(dir=output) as stream:
            stream.write(b'check')
        writable = True
    except OSError:
        writable = False
    print(json.dumps(dict(python=sys.version.split()[0], dependencies=dependencies,
        output_writable=writable, sources={name: ('manual' if not source.lookup else
        'ready' if not source.keys or status(name)['configured'] else 'key_needed')
        for name, source in REGISTRY.items()}), indent=2))
    return 0 if writable else 1


if __name__ == '__main__':
    raise SystemExit(main())
