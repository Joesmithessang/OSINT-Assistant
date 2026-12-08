from .preferences import load as load_preferences
import datetime as dt
import hashlib
import json
import os
import struct
import re
import threading
from pathlib import Path
from tempfile import TemporaryDirectory

from .engine import now
from .indicators import identify
from .providers import REGISTRY
from .brief import summarize
from .outputs import evidence_csv, triage_notes
from .manual import validate_fields, template
from .cases import event_root, screenshot_name
from .credentials import resolve

_EXPORT_LOCK = threading.RLock()


def collection_folder_name(root, reference, saved_at):
    months = ('Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec')
    base = f'OSINT-#{reference}-{months[saved_at.month - 1]}-{saved_at.day}-{saved_at.year}'
    name, number = base, 1
    while (root / name).exists():
        number += 1
        name = f'{base}-{number:02d}'
    return name


def load_manual(path, indicator, selected):
    with Path(path).open('rb') as stream:
        raw = stream.read(1024 * 1024 + 1)
    return parse_manual(raw, indicator, selected)


def parse_manual(raw, indicator, selected):
    if len(raw) > 1024 * 1024:
        raise ValueError('Manual record exceeds 1 MiB')
    obj = json.loads(raw)
    required = {'source', 'indicator', 'observed_at', 'observation', 'report_url'}
    if not isinstance(obj, dict) or not required <= set(obj) or set(obj) - required - {'transcribed_text', 'fields', 'review_status', 'additional_data', 'include_additional_in_notes', 'template_version', 'field_overrides', 'custom_fields'}:
        raise ValueError('Invalid manual evidence fields (see README)')
    if not all(isinstance(v, str) and v.strip() for k, v in obj.items() if k not in ('fields', 'additional_data', 'include_additional_in_notes', 'observation', 'field_overrides', 'custom_fields')):
        raise ValueError('Manual fields must be nonempty strings')
    if not isinstance(obj['observation'], str):
        raise ValueError('Observation must be text')
    additional = obj.get('additional_data', '')
    if not isinstance(additional, str) or len(additional) > 30000:
        raise ValueError('Additional data must be text up to 30,000 characters')
    include = obj.get('include_additional_in_notes', False)
    if type(include) is not bool:
        raise ValueError('Include additional data must be true or false')
    obj['additional_data'] = additional.strip()
    obj['include_additional_in_notes'] = include
    kind, value = identify(obj['indicator'])
    if (kind, value) != identify(indicator) or obj['source'] not in selected or kind not in REGISTRY[obj['source']].kinds:
        raise ValueError('Manual source or indicator mismatch')
    if dt.datetime.fromisoformat(obj['observed_at'].replace('Z', '+00:00')).tzinfo is None:
        raise ValueError('Manual observation needs a timezone')
    if len(obj['report_url']) > 8192:
        raise ValueError('Report URL must be at most 8,192 characters')
    if identify(obj['report_url'])[0] != 'url':
        raise ValueError('Expected a report URL')
    if 'fields' in obj and not isinstance(obj['fields'], dict):
        raise ValueError('Structured findings must be an object')
    if obj['source'] == 'anyrun' and obj.get('fields', {}).get('task_url'):
        task_url = obj['fields'].pop('task_url')
        if not isinstance(task_url, str) or len(task_url) > 8192: raise ValueError('Task URL must be text up to 8,192 characters')
        obj['report_url'] = task_url.strip()
        if identify(obj['report_url'])[0] != 'url': raise ValueError('Expected a valid Task URL')
    version = obj.get('template_version')
    if version not in (None, '1.1', '1.2', '1.3', '1.4', '1.5', '1.6'):
        raise ValueError('Unsupported manual template version')
    if version in ('1.4','1.5') and obj['source'] != 'urlscan':
        raise ValueError('Template 1.4 applies to URLScan')
    if version == '1.6' and obj['source'] != 'abuseipdb':
        raise ValueError('Template 1.6 applies to AbuseIPDB')
    modern_vt = obj['source'] == 'virustotal' and (version in ('1.2', '1.3') or 'vendors_analysis' in obj.get('fields', {}))
    if version == '1.2' and (not modern_vt or kind != 'url'):
        raise ValueError('Template 1.2 applies to VirusTotal URLs')
    if version == '1.3' and not modern_vt:
        raise ValueError('Template 1.3 applies to VirusTotal')
    selected_version = ('1.2' if kind == 'url' and version != '1.3' else '1.3') if modern_vt else '1.1'
    if obj['source'] == 'urlscan':
        selected_version = '1.5'
    if obj['source'] == 'abuseipdb':
        selected_version = '1.6'
        from .abuseipdb_manual import parse_report
        parse_report(obj.get('fields', {}).get('report_text') or '', obj['indicator'])
    if modern_vt and 'fields' not in obj:
        raise ValueError('VirusTotal findings are required')
    if 'fields' in obj:
        obj['fields'] = validate_fields(obj['source'], kind, obj['fields'], selected_version, obj.get('review_status', 'recorded'))
        obj['field_labels'] = {f['key']: f['label'] for f in template(obj['source'], kind, selected_version)}
        if obj['source'] == 'abuseipdb':
            from .abuseipdb_manual import LABELS
            obj['field_labels'].update(LABELS)
        obj['template_version'] = selected_version
    from .manual_edits import apply_edits
    apply_edits(obj)
    if obj.get('review_status', 'recorded') not in ('recorded', 'no_results', 'unavailable'):
        raise ValueError('Invalid manual review status')
    if obj.get('review_status', 'recorded') == 'recorded' and not (obj.get('custom_fields') or obj['observation'].strip() or additional.strip() or obj.get('transcribed_text') or any(v is not None for v in obj.get('fields', {}).values())):
        raise ValueError('Enter a provider finding, observation or additional data')
    return dict(obj, provenance='analyst_manual', imported_at=now(), input_sha256=hashlib.sha256(raw).hexdigest())


def scan_summary(scan):
    task = scan.get('task') or {}
    page = scan.get('page') or {}
    verdict = (scan.get('verdicts') or {}).get('overall') or {}
    stats = scan.get('stats') or {}
    values = {
        'Scan time (UTC)': task.get('time'),
        'Submitted URL': task.get('url'),
        'Final URL': page.get('url'),
        'Page title': page.get('title'),
        'Domain': page.get('domain'),
        'IP': page.get('ip'),
        'ASN': page.get('asn'),
        'Provider overall malicious flag': verdict.get('malicious'),
        'Provider overall score': verdict.get('score'),
        'Provider overall hasVerdicts': verdict.get('hasVerdicts'),
        'Content bytes recorded': stats.get('dataLength'),
        'Redirect chain': scan.get('redirects'),
        'Report URL': scan.get('report_url'),
        'Screenshot reference': scan.get('screenshot'),
    }
    lines = ['  Existing scan']
    for label, value in values.items():
        display = 'unavailable' if value is None else json.dumps(value, ensure_ascii=True)
        lines.append(f'    {label}: {display}')
    if scan.get('detail_error'):
        lines.append('    Detail retrieval error: ' + json.dumps(scan['detail_error']))
    return lines


def note(report):
    case = report['collection']
    ioc = report['indicator']
    summary = report['summary']
    lines = ['OSINT EVIDENCE REPORT', f"{ioc['type']}  {ioc['value']}", report['case_id'],
             f"{report['mode'].upper()} | {case['started_at']} | {case['duration_seconds']} s",
             f"API coverage: {summary['sources_queried']} queried, {summary['sources_successful']} with findings, "
             f"{summary['sources_no_results']} without matches, {summary['sources_failed']} failed.", '']
    for name, row in report['sources'].items():
        origin = ' | cached from ' + row['queried_at'] if row['cache_hit'] else ''
        lines.append(f"{name} | {row['status']}{origin}")
        if row['error']:
            lines.append('  ' + row['error'])
        for field, val in (row['findings'] or {}).items():
            if name == 'urlscan' and field == 'recent_scans' and isinstance(val, list):
                for scan in val:
                    lines.extend(scan_summary(scan))
                continue
            display = json.dumps(val, ensure_ascii=True)
            lines.append(f"  {field}: " + (display if len(display) <= 500 else display[:500] + '... [see JSON]'))
        if row['report_url']:
            lines.append('  ' + row['report_url'])
        lines.append('')
    for item in report['manual_evidence']:
        lines.extend([f"Analyst observation | {item['source']} | {item['observed_at']}",
                      json.dumps(item['observation']), item['report_url'], ''])
        if item.get('transcribed_text'):
            lines.extend(['  Previously recorded text:', json.dumps(item['transcribed_text']), ''])
        if item.get('additional_data'):
            lines.extend(['  Additional analyst data:', json.dumps(item['additional_data']),
                          '  Include in OSINT notes: ' + str(item.get('include_additional_in_notes', False)), ''])
        if item.get('fields'):
            lines.extend([item.get('review_status', 'recorded'), json.dumps(item['fields']), ''])
    if 'screenshots' in report:
        lines.append(report['screenshots'])
    return '\n'.join(lines) + '\n'


def load_cache(path, indicator):
    path = Path(path)
    data = path.read_bytes()
    manifest = json.loads(path.with_name('manifest.json').read_text(encoding='utf8'))
    if not any(f['file'] == 'evidence.json' and f['sha256'] == hashlib.sha256(data).hexdigest() for f in manifest['files']):
        raise ValueError('Cached evidence failed manifest verification')
    report = json.loads(data)
    if report['mode'] != 'live' or report['schema_version'] != '0.2' or identify(report['indicator']['value']) != identify(indicator):
        raise ValueError('Cache requires matching live evidence for this indicator')
    cutoff = dt.datetime.now(dt.timezone.utc)
    rows = {}
    for name, row in report['sources'].items():
        if row['status'] not in ('success', 'no_results') or not row['queried_at']:
            continue
        age = cutoff - dt.datetime.fromisoformat(row['queried_at'])
        if dt.timedelta(0) <= age <= dt.timedelta(minutes=15):
            rows[name] = dict(row, cache_hit=True, cached_from=report['case_id'], requests=0, duration_ms=0, credits=None)
    return rows


def read_screenshot(path):
    with Path(path).open('rb') as stream:
        data = stream.read(10 * 1024**2 + 1)
    return validate_screenshot(data)


def validate_screenshot(data):
    if len(data) > 10 * 1024**2 or not data.startswith(bytes.fromhex('89504e470d0a1a0a')) or data[12:16] != b'IHDR' or data[-8:-4] != b'IEND':
        raise ValueError('Expected a PNG screenshot up to 10 MiB')
    if len(data) < 45:
        raise ValueError('Incomplete PNG screenshot')
    width, height = struct.unpack('>II', data[16:24])
    if not width or not height or width * height > 40_000_000:
        raise ValueError('Screenshot dimensions exceed 40 megapixels or are invalid')
    return data


def export(report, output, screenshots=(), attachments=(), *, replace_existing=False):
    with _EXPORT_LOCK:
        return _export(report, output, screenshots, attachments, replace_existing=replace_existing)


def _export(report, output, screenshots=(), attachments=(), *, replace_existing=False):
    document = json.dumps(report, ensure_ascii=False)
    for source_name, source in REGISTRY.items():
        saved_key = resolve(source_name) if source.keys else None
        if saved_key and saved_key in document:
            raise ValueError('Evidence contains a configured credential')
        for key_name in source.keys:
            key = os.environ.get(key_name)
            if key and key in document:
                raise ValueError('Evidence contains a configured credential')
    root = event_root(output, report['event_ref']) if report.get('event_ref') else Path(output)
    root.mkdir(parents=True, exist_ok=True)
    if report.get('event_ref') and not replace_existing:
        report['case_id'] = collection_folder_name(root, root.name, dt.datetime.now().astimezone())
    folder = root / report['case_id']
    with TemporaryDirectory(dir=root) as temp:
        stage = Path(temp) / 'package'
        stage.mkdir()
        files = []
        image_names = set()
        for name, payload in attachments:
            if not re.fullmatch(r'attachments/[0-9a-f]{64}\.(pdf|txt|json|csv|log)', name):
                raise ValueError('Invalid attachment name')
            if name in image_names:
                continue
            (stage / 'attachments').mkdir(exist_ok=True)
            (stage / name).write_bytes(payload)
            files.append(dict(file=name, sha256=hashlib.sha256(payload).hexdigest()))
            image_names.add(name)
        screenshots = list(screenshots)
        reserved = {record.get('screenshot') for record, _ in screenshots}
        image_digests = {}
        for record, image in screenshots:
            digest = hashlib.sha256(image).hexdigest()
            source = record['source']
            if source not in REGISTRY:
                raise ValueError('Unknown screenshot source')
            name = record.get('screenshot')
            if name:
                if not screenshot_name(name) or not (name.startswith(f'{source}-') or name.startswith(f'screenshots/{source}/') or name.startswith(f'screenshots/{source}-')):
                    raise ValueError('Invalid screenshot path for source')
            else:
                sequence = 1
                name = f'{source}-{sequence:03d}.png'
                while name in reserved or name in image_names:
                    sequence += 1
                    name = f'{source}-{sequence:03d}.png'
            if name in image_digests and image_digests[name] != digest:
                raise ValueError('Different screenshots cannot share a filename')
            image_digests[name] = digest
            record['screenshot'] = name
            record.setdefault('attachment', dict(acquisition='file', captured_at=None, attached_at=record.get('imported_at', now())))
            record['attachment']['sha256'] = digest
            (stage / name).parent.mkdir(parents=True, exist_ok=True)
            (stage / name).write_bytes(image)
            if name not in image_names:
                files.append(dict(file=name, sha256=digest, source=record['source'], observed_at=record['observed_at'],
                                  indicator=record['indicator'], provenance='analyst_manual'))
                image_names.add(name)
        content = {'evidence.json': json.dumps(report, indent=2, ensure_ascii=True),
                   'osint_report.txt': note(report),
                   'evidence_summary.json': json.dumps(summarize(report), indent=2, ensure_ascii=True),
                   'evidence.csv': evidence_csv([report]),
                   'triage_notes.txt': triage_notes(report, load_preferences(output))}
        for name, data in content.items():
            payload = data.encode('utf8')
            (stage / name).write_bytes(payload)
            files.append(dict(file=name, sha256=hashlib.sha256(payload).hexdigest()))
        manifest = dict(case_id=report['case_id'], exported_at=now(), mode=report['mode'],
                        sources=list(report['sources']), raw_retention='off', files=files)
        (stage / 'manifest.json').write_text(json.dumps(manifest, indent=2), encoding='utf8')
        if sum(p.stat().st_size for p in stage.rglob('*') if p.is_file()) > 32 * 1024**2:
            raise ValueError('Collection exceeds the 32 MiB evidence limit')
        previous = None
        if replace_existing:
            # The temporary backup is removed only after the staged package commits.
            if folder.is_symlink() or folder.resolve().parent != root.resolve():
                raise ValueError('Invalid saved findings folder')
            previous = Path(temp) / 'previous'
            os.rename(folder, previous)
        try:
            os.rename(stage, folder)
        except OSError:
            if previous is not None: os.rename(previous, folder)
            raise
    return folder
