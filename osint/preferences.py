"""Small, local workspace preferences. Never part of collected evidence."""
import json
import os
from pathlib import Path
import tempfile
import threading

LOCK = threading.RLock()


def defaults():
    from .catalog import ACTIVE_SOURCES
    return dict(note_order='size', source_order=list(ACTIVE_SOURCES), collapse_after_save=True, compact_layout=False)


def validate(value):
    base = defaults()
    if not isinstance(value, dict) or set(value) != set(base):
        raise ValueError('Invalid workspace settings')
    if value['note_order'] not in ('size', 'custom'):
        raise ValueError('Choose Automatic or Custom note order')
    order = value['source_order']
    if not isinstance(order, list) or any(not isinstance(x, str) for x in order) or len(order) != len(set(order)) or set(order) != set(base['source_order']):
        raise ValueError('Include each available source once in the source order')
    if any(type(value[key]) is not bool for key in ('collapse_after_save','compact_layout')):
        raise ValueError('Layout settings must be on or off')
    return dict(value)


def load(root):
    with LOCK:
        try:
            value = json.loads((Path(root) / '.workspace-settings.json').read_text(encoding='utf-8'))
            # New providers join the end; retired providers leave the preference list.
            base = defaults()
            order = value.get('source_order', [])
            if isinstance(order, list):
                value['source_order'] = list(dict.fromkeys(x for x in order if isinstance(x,str) and x in base['source_order']))
                value['source_order'] += [x for x in base['source_order'] if x not in value['source_order']]
            return validate(value)
        except (OSError, ValueError, TypeError, AttributeError):
            return defaults()


def save(root, value):
    value = validate(value)
    root = Path(root); root.mkdir(parents=True, exist_ok=True)
    with LOCK:
        fd, name = tempfile.mkstemp(prefix='.settings-', suffix='.tmp', dir=root)
        try:
            with os.fdopen(fd,'w',encoding='utf-8') as stream:
                json.dump(value,stream,indent=2)
            os.replace(name,root / '.workspace-settings.json')
        finally:
            Path(name).unlink(missing_ok=True)
    return value
