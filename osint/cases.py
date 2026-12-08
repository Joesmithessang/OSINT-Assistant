"""Bounded, verified access to local case packages."""
from .preferences import load as load_preferences
import hashlib
import io
import json
from pathlib import Path
import re
import zipfile

CASE = re.compile(r'OSINT-(?:[0-9a-f]{32}|#[A-Z0-9][A-Z0-9_-]{0,79}-(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)-[0-9]{1,2}-[0-9]{4}(?:-[0-9]{2,})?)')
ARTIFACTS = ('evidence.json', 'osint_report.txt', 'manifest.json', 'evidence_handoff.json', 'evidence_brief.md', 'evidence_summary.json', 'evidence.csv', 'triage_notes.txt')


def screenshot_name(name):
    """Accept source-named PNG artifacts and existing stored screenshot paths."""
    return isinstance(name, str) and bool(re.fullmatch(r'[a-z]+-[0-9]{3,}\.png', name) or re.fullmatch(r'screenshots/(?P<source>[a-z]+)/(?P=source)-[0-9]{3,}\.png', name) or re.fullmatch(r'screenshots/[a-z]+-[0-9a-f]{64}\.png', name))


def event_ref(value):
    if not isinstance(value, str):
        raise ValueError('Enter a case/event ID')
    value = value.strip().upper()
    if re.fullmatch(r'#?\d+', value):
        value = 'CASE-' + value.lstrip('#')
    if not re.fullmatch(r'[A-Z0-9][A-Z0-9_-]{0,79}', value) or value.split('-')[0] in {'CON','PRN','AUX','NUL'} or re.fullmatch(r'(COM|LPT)[0-9]', value):
        raise ValueError('Use a case ID up to 80 letters, numbers, hyphens or underscores, e.g. CASE-12345')
    return value


def event_root(root, ref):
    root = Path(root).resolve()
    folder = root / event_ref(ref)
    if folder.is_symlink() or folder.resolve().parent != root:
        raise ValueError('Invalid event folder')
    return folder


def candidates(root):
    root = Path(root)
    yield from (p for p in root.glob('OSINT-*') if CASE.fullmatch(p.name))
    for group in root.iterdir() if root.exists() else ():
        if group.is_symlink() or not group.is_dir() or CASE.fullmatch(group.name):
            continue
        try:
            if event_ref(group.name) != group.name:
                continue
        except ValueError:
            continue
        yield from (p for p in group.glob('OSINT-*') if CASE.fullmatch(p.name))


def open_case(root, case_id):
    if not isinstance(case_id, str) or not CASE.fullmatch(case_id):
        raise ValueError('Invalid case identifier')
    root = Path(root).resolve()
    folder = root / case_id
    if not folder.exists():
        matches = [p for p in candidates(root) if p.name == case_id]
        if len(matches) != 1:
            raise ValueError('Collection not found or ambiguous')
        folder = matches[0]
    if folder.is_symlink() or not folder.resolve().is_relative_to(root) or folder.parent.is_symlink():
        raise ValueError('Invalid case folder')
    manifest_path = folder / 'manifest.json'
    if manifest_path.is_symlink() or manifest_path.stat().st_size > 1024 * 1024:
        raise ValueError('Invalid manifest')
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    names = set()
    total = 0
    for entry in manifest['files']:
        name = entry['file']
        if not isinstance(name, str) or name in names or not (name in ARTIFACTS and name != 'manifest.json' or screenshot_name(name) or re.fullmatch(r'attachments/[0-9a-f]{64}\.(pdf|txt|json|csv|log)', name)):
            raise ValueError('Unexpected artifact')
        path = folder / name
        if path.is_symlink() or not path.resolve().is_relative_to(folder.resolve()):
            raise ValueError('Invalid artifact path')
        total += path.stat().st_size
        if total > 32 * 1024 * 1024:
            raise ValueError('Case exceeds 32 MiB review limit')
        if hashlib.sha256(path.read_bytes()).hexdigest() != entry['sha256']:
            raise ValueError('Case integrity check failed')
        names.add(name)
    if not {'evidence.json', 'osint_report.txt'} <= names:
        raise ValueError('Required evidence is missing')
    report = json.loads((folder / 'evidence.json').read_text(encoding='utf-8'))
    if report['case_id'] != case_id or manifest['case_id'] != case_id:
        raise ValueError('Case identity mismatch')
    if report.get('event_ref') and folder.parent != event_root(root, report['event_ref']):
        raise ValueError('Event identity mismatch')
    return folder, report, names


def history(root):
    rows, skipped = [], 0
    root = Path(root)
    folders = sorted(candidates(root), key=lambda p: p.name)
    for folder in folders[-500:]:
        try:
            _, report, _ = open_case(root, folder.name)
            rows.append(dict(case_id=folder.name, event_ref=report.get('event_ref'), derived_from=report.get('derived_from'), indicator=report['indicator'], mode=report['mode'],
                             completed_at=report.get('reviewed_at', report['collection']['completed_at']), status=report['collection']['overall_status']))
        except (OSError, ValueError, KeyError, TypeError):
            skipped += 1
    rows.sort(key=lambda row: row['completed_at'], reverse=True)
    return dict(cases=rows[:100], skipped=skipped, truncated=len(folders) > 500 or len(rows) > 100)


def archive(folder, names):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as package:
        for name in sorted(set(names) | {'manifest.json'}):
            package.write(folder / name, name)
    return buffer.getvalue()


def event_collections(root, reference):
    """Return verified current observations and stable, first-seen IOC labels."""
    reference = event_ref(reference)
    group = event_root(root, reference)
    folders = list(group.glob('OSINT-*'))
    if len(folders) > 500:
        raise ValueError('Case exceeds the 500 collection limit')
    verified = [open_case(root, folder.name) for folder in folders]
    if any(folder.parent != group or report.get('event_ref') != reference for folder, report, _ in verified):
        raise ValueError('Case grouping does not match evidence metadata')
    parents = {report.get('derived_from') for _, report, _ in verified}
    current = [(folder, report, names) for folder, report, names in verified if report['case_id'] not in parents]
    first_seen = {}
    for _, report, _ in verified:
        key = (report['indicator']['type'], report['indicator']['value'])
        stamp = (report['collection']['started_at'], report['case_id'])
        first_seen[key] = min(first_seen.get(key, stamp), stamp)
    keys = sorted(first_seen, key=lambda key: first_seen[key])
    labels = {key: ('IOC' if len(keys) == 1 else f'IOC-{index + 1}') for index, key in enumerate(keys)}
    current.sort(key=lambda item: (keys.index((item[1]['indicator']['type'], item[1]['indicator']['value'])),
                                  item[1]['collection']['started_at'], item[1]['case_id']))
    return current, labels


def case_notes(current, labels, preferences=None):
    """One case note, grouped by IOC, retaining independent observations."""
    from .outputs import triage_notes
    sections = []
    for key, label in labels.items():
        reports = [report for _, report, _ in current
                   if (report['indicator']['type'], report['indicator']['value']) == key]
        if not reports:
            continue
        notes = [triage_notes(report, preferences).strip().split('\n', 1) for report in reports]
        lines = ([label] if len(labels) > 1 else []) + [notes[0][0]]
        for index, note in enumerate(notes, 1):
            if len(reports) > 1:
                lines.append('Observation ' + str(index))
            if len(note) > 1:
                lines.extend(['', note[1].strip()])
        sections.append('\n'.join(lines))
    reference = next((report.get('event_ref') for _,report,_ in current if report.get('event_ref')), None)
    return (('#' + reference + '\n\n') if reference else '') + '\n\n'.join(sections).rstrip() + '\n'


def event_workspace(root, reference):
    reference = event_ref(reference)
    current, labels = event_collections(root, reference)
    indicators = []
    for key, label in labels.items():
        observations = [report for _, report, _ in current
                        if (report['indicator']['type'], report['indicator']['value']) == key]
        observations.sort(key=lambda report: (report.get('reviewed_at', report['collection']['completed_at']), report['case_id']), reverse=True)
        indicators.append(dict(label=label, indicator=dict(type=key[0], value=key[1]),
                               collections=[dict(case_id=r['case_id'], mode=r['mode']) for r in observations]))
    from .case_notes import note_state
    return dict(event_ref=reference, indicators=indicators, **note_state(root, reference, case_notes(current, labels, load_preferences(root))))


def event_archive(root, reference):
    """Bundle current saved collections with complete JSON, CSV and the effective case note."""
    from .outputs import evidence_csv, triage_notes
    reference = event_ref(reference)
    current, labels = event_collections(root, reference)
    if not current:
        raise ValueError('Case is empty')
    total = sum((folder / name).stat().st_size for folder, _, names in current for name in names)
    if total > 128 * 1024**2:
        raise ValueError('Case bundle exceeds 128 MiB; download individual collections')
    packets = []
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as package:
        for folder, report, names in current:
            label = labels[(report['indicator']['type'], report['indicator']['value'])]
            packet = dict(report, ioc_label=label, artifact_base=folder.name + '/')
            packets.append(packet)
            for name in sorted(set(names) | {'manifest.json'}):
                package.write(folder / name, folder.name + '/' + name)
        package.writestr('case_evidence.json', json.dumps(dict(schema_version='1.0', event_ref=reference,
            scope='Current saved collections. Independent lookups remain separate observations.',
            collections=packets), indent=2))
        package.writestr('case_evidence.csv', evidence_csv(packets))
        from .case_notes import note_state
        package.writestr('case_triage_notes.txt', note_state(root, reference, case_notes(current, labels, load_preferences(root)))['triage_notes'])
    return buffer.getvalue()
