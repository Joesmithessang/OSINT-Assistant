"""Updates to an existing indicator preserve other providers and attachments."""
import copy
from collections import Counter

from .engine import collect, FAILURES
from .indicators import identify, eligible
from .catalog import ACTIVE_SOURCES as REGISTRY
from .cases import open_case
from .saved_findings import save_findings, updated_at


def refresh_summary(report):
    rows = report['sources'].values()
    counts = Counter(row['status'] for row in rows)
    report['summary'].update(by_status=dict(counts), sources_queried=sum(bool(r['requests']) for r in rows),
        sources_failed=sum(counts[s] for s in FAILURES),
        sources_skipped=sum(not r['requests'] and not r['cache_hit'] for r in rows),
        sources_requiring_license=counts['license_required'])
    for key, status in [('sources_successful','success'), ('sources_partial','partial'), ('sources_no_results','no_results')]:
        report['summary'][key] = counts[status]
    report['collection']['overall_status'] = 'mock' if report['mode'] == 'mock' else (
        'complete' if all(r['status'] in ('success','no_results','disabled','not_applicable') for r in rows) else 'partial')


def collect_saved_source(root, body):
    """One explicit lookup; failed requests never erase previously saved results.

The HTTP controller serializes API calls. The save layer rejects concurrent
edits before replacing the collection package. Manual observations stay intact.
"""
    folder, original, names = open_case(root, body.get('case_id'))
    if body.get('expected_updated_at') != updated_at(original):
        raise ValueError('Findings changed. Reopen this indicator before collecting.')
    source = body.get('source')
    if source not in REGISTRY or REGISTRY[source].lookup is None:
        raise ValueError('This source supports manual entry only')
    kind, value = identify(original['indicator']['value'])
    if kind not in REGISTRY[source].kinds:
        raise ValueError('Source does not support this indicator')
    if not eligible(kind, value):
        raise ValueError('API lookup is unavailable for reserved or non-public indicators')
    if original['mode'] != 'live':
        raise ValueError('Start a new lookup for this older synthetic test record')
    previous = original['sources'].get(source) or {}
    if previous.get('findings') is not None and body.get('replace') is not True:
        raise ValueError('Confirm replacement of the saved API findings')
    from .urlscan_scan import options
    scan_options = options(body.get('urlscan_options'), kind, api=True) if source == 'urlscan' else {}
    row = collect(source, kind, value, 'live', [source], True, urlscan_options=scan_options)
    if row.get('findings') is None:
        message = row.get('error') or 'Source lookup failed'
        raise ValueError(f'{message} Saved findings have not changed.')
    report = copy.deepcopy(original)
    report['sources'][source] = row
    plan = report.setdefault('collection_plan', {})
    plan['api_sources'] = list(dict.fromkeys(plan.get('api_sources', []) + [source]))
    if source == 'urlscan': plan['urlscan_options'] = scan_options
    refresh_summary(report)
    images = [(record, (folder / record['screenshot']).read_bytes())
              for record in report['manual_evidence'] if record.get('screenshot')]
    attachments = [(name, (folder / name).read_bytes()) for name in names if name.startswith('attachments/')]
    destination = save_findings(report, original, root, images, attachments)
    return destination, report
