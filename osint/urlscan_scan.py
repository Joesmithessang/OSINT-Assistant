"""Explicit URLScan submission and bounded result polling. Never retry a POST."""
import time
from uuid import UUID

from .errors import Outcome


def scan_target(kind, value):
    if kind == 'domain':
        return 'https://' + value + '/'
    if kind == 'ip':
        return 'http://' + ('[' + value + ']' if ':' in value else value) + '/'
    if kind == 'url':
        return value
    raise ValueError('URLScan supports URLs, domains and public IPs')


def options(value, kind, api=False):
    value = value or {}
    if not isinstance(value, dict) or set(value) - {'action', 'visibility'}:
        raise ValueError('Invalid URLScan options')
    if value.get('action', 'scan') != 'scan':
        raise ValueError('URLScan now supports scans only; search manually on the provider site')
    visibility = value.get('visibility')
    if api and visibility not in ('public', 'unlisted', 'private'):
        raise ValueError('Choose URLScan visibility before submitting a scan')
    return dict(action='scan', visibility=visibility)


def normalize(detail, ident):
    if detail.get('task', {}).get('uuid') != ident:
        raise ValueError('Result ID differs from submitted scan')
    from .providers import fields
    record = dict(report_url=f'https://urlscan.io/result/{ident}/',
                  screenshot=f'https://urlscan.io/screenshots/{ident}.png')
    for section, names in (
        ('task', 'uuid time url visibility'),
        ('page', 'url title domain ip asn asnname country city server status mimeType tlsIssuer tlsValidFrom tlsValidDays redirected domainAgeDays umbrellaRank'),
        ('stats', 'uniqIPs uniqCountries uniqDomains dataLength encodedDataLength requests securePercentage IPv6Percentage')):
        record[section] = fields(detail.get(section) or {}, names)
    for item in ((detail.get('meta') or {}).get('processors') or {}).get('geoip', {}).get('data', []):
        if item.get('ip') == record['page'].get('ip'):
            record['page']['country_name'] = (item.get('geoip') or {}).get('country_name')
            break
    record['contacted'] = fields(detail.get('lists') or {}, 'ips domains countries asns')
    data = detail.get('data') or {}
    requests = data.get('requests')
    record['http_transactions'] = len(requests) if isinstance(requests, list) else None
    record['http_transactions_basis'] = 'data.requests array length' if isinstance(requests, list) else None
    record['cookies'] = len(data['cookies']) if isinstance(data.get('cookies'), list) else None
    record['redirects'] = data.get('redirects')
    record['verdicts'] = detail.get('verdicts')
    from .outputs import source_lines
    record['summary_text'] = '\n'.join(source_lines('urlscan', {'action':'scan', 'recent_scans':[record]}, record['task'].get('time')))
    return record


def scan(client, kind, value, visibility, submission=None):
    mock = getattr(client, 'mock', False)
    if submission is None:
        options(dict(action='scan', visibility=visibility), kind, api=True)
        url = scan_target(kind, value)
        if mock:
            detail = client('GET', 'https://urlscan.io/api/v1/result/demo/')
            submission = dict(uuid=detail['task']['uuid'], url=url, visibility=visibility)
        else:
            submission = client('POST', 'https://urlscan.io/api/v1/scan/',
                                headers={'API-Key': client.key}, json=dict(url=url, visibility=visibility))
        initial = True
    else:
        initial = False
    ident = str(UUID(submission['uuid']))
    reference = f'https://urlscan.io/result/{ident}/'
    findings = dict(action='scan', submission={k: submission.get(k) for k in ('uuid', 'url', 'visibility', 'country')},
                    recent_scans=[], result_status='pending')
    if initial and not mock:
        time.sleep(10)
    # At most six GETs; retain the accepted task even if retrieval fails.
    for attempt in range(6):
        try:
            detail = client('GET', f'https://urlscan.io/api/v1/result/{ident}/',
                            headers={'API-Key': client.key}, missing_ok=True)
            findings['recent_scans'] = [normalize(detail, ident)]
            findings['result_status'] = 'complete'
            break
        except Outcome as exc:
            if exc.status == 'no_results':
                if attempt < 5 and not mock:
                    time.sleep(2)
                    continue
            else:
                findings['retrieval_error'] = exc.status
            break
        except Exception as exc:
            findings['retrieval_error'] = type(exc).__name__
            break
    return findings, reference
