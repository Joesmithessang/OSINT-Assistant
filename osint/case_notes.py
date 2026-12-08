"""Optional analyst-written case note, independent of collected findings."""
import hashlib
import json
import os
import threading
from tempfile import NamedTemporaryFile
from .cases import event_root

LOCK = threading.RLock()


def digest(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def note_state(root, reference, generated):
    path = event_root(root, reference) / 'case_note.json'
    if path.is_symlink():
        raise ValueError('Invalid case note path')
    saved = None
    if path.exists():
        if path.stat().st_size > 1024 * 1024:
            raise ValueError('Case note is too large')
        saved = json.loads(path.read_text(encoding='utf-8'))
    text = saved['text'] if saved else generated
    return dict(triage_notes=text, note_edited=saved is not None,
                note_stale=bool(saved and saved['generated_digest'] != digest(generated)),
                note_token=digest(json.dumps(saved, sort_keys=True)), generated_digest=digest(generated))


def save_note(root, reference, generated, text, expected_token, expected_generated, reset=False):
    with LOCK:
        state = note_state(root, reference, generated)
        if expected_token != state['note_token'] or expected_generated != state['generated_digest']:
            raise ValueError('Case note or findings changed. Reopen the case before saving.')
        path = event_root(root, reference) / 'case_note.json'
        if reset:
            path.unlink(missing_ok=True)
        else:
            if not isinstance(text, str) or not text.strip() or len(text) > 100000:
                raise ValueError('Enter a case note between 1 and 100,000 characters')
            with NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent, delete=False) as file:
                temp = file.name
                json.dump(dict(text=text, generated_digest=digest(generated)), file, ensure_ascii=False)
            try:
                os.replace(temp, path)
            finally:
                if os.path.exists(temp): os.unlink(temp)
        return note_state(root, reference, generated)
