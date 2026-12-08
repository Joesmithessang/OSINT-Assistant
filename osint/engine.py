import datetime as dt
import json
import os
import time
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urljoin

import requests

from .indicators import eligible, identify, subtype
from .providers import REGISTRY
from .errors import Outcome
from .credentials import resolve

SOURCES = list(REGISTRY)
FAILURES = {'request_failed', 'invalid_response', 'timeout', 'rate_limited', 'authentication_failed', 'access_denied'}


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


class Client:
    def __init__(self, key, timeout, entry):
        self.key = key
        self.timeout = timeout
        self.entry = entry

    def __call__(self, method, url, missing_ok=False, redirect_bases=(), **kwargs):
        if self.entry['queried_at'] is None:
            self.entry['queried_at'] = now()
        for attempt in range(3):
            self.entry['requests'] += 1
            with requests.request(method, url, timeout=(4, self.timeout), allow_redirects=False, **kwargs) as response:
                code = response.status_code
                self.entry['http_status'] = code
                if code in (301, 302, 303, 307, 308) and redirect_bases and method == 'GET' and not self.key and attempt < 2:
                    destination = urljoin(url, response.headers.get('Location', ''))
                    if destination == url or not any(destination.startswith(base) for base in redirect_bases):
                        raise Outcome('request_failed', 'RDAP redirect outside IANA-listed HTTPS services')
                    url = destination
                    continue
                if code == 200:
                    body = response.json()
                    if self.key and self.key in json.dumps(body, ensure_ascii=False):
                        raise Outcome('invalid_response', 'Response contained configured credentials')
                    self.last_url = url
                    return body
                if code == 404 and missing_ok:
                    raise Outcome('no_results', 'No existing report')
                if method == 'GET' and code in (502, 503, 504) and attempt < 2 and 'Retry-After' not in response.headers:
                    time.sleep(0.25 * 2**attempt)
                    continue
                status = {401: 'authentication_failed', 403: 'access_denied', 429: 'rate_limited'}
                raise Outcome(status.get(code, 'request_failed'), f'HTTP {code}')


def collect(name, kind, value, mode, selected, explicit, urlscan_options=None, submission=None):
    source = REGISTRY[name]
    start = time.monotonic()
    item = dict(status='disabled', queried_at=None, findings=None, report_url=None, error=None,
                duration_ms=0, requests=0, cache_hit=False, credits=None)
    if name not in selected:
        return item
    try:
        if kind not in source.kinds:
            raise Outcome('not_applicable', 'Unsupported indicator type')
        if mode == 'live' and not eligible(kind, value):
            raise Outcome('not_applicable', 'Non-public or reserved indicator')
        if source.lookup is None:
            raise Outcome(source.fallback, 'Import an authorized manual observation')
        if mode == 'mock':
            def client(*args, **kwargs):
                if name == 'rdap':
                    from .rdap import mock_response
                    return mock_response(args[1])
                fixture = 'apivoid_url' if name == 'apivoid' and kind == 'url' else name
                if name == 'urlscan' and '/result/' in args[1]:
                    fixture = 'urlscan_detail'
                raw = json.loads((Path(__file__).with_name('fixtures') / (fixture + '.json')).read_text())
                if name == 'abuseipdb':
                    raw['data']['ipAddress'] = value
                return raw
            client.key = 'synthetic'
            client.mock = True
        else:
            if name == 'apivoid' and not explicit:
                raise Outcome('not_configured', 'Select apivoid explicitly to authorize vendor reputation checks and credit usage')
            if name == 'virustotal' and not explicit:
                raise Outcome('not_configured', 'Select virustotal explicitly; provider queries can trigger scanning and dataset inclusion')
            key = resolve(name) if source.keys else None
            if source.keys and not key:
                status = 'license_required' if name == 'anyrun' else 'not_configured'
                raise Outcome(status, 'Set ' + source.keys[0] + ' for an authorized account')
            client = Client(key, source.timeout, item)
        if name == 'urlscan':
            if not submission and not (urlscan_options or {}).get('visibility'):
                raise Outcome('not_configured', 'Choose scan visibility before submitting to URLScan')
            from .urlscan_scan import scan
            findings, reference = scan(client, kind, value, (urlscan_options or {}).get('visibility'), submission)
        else:
            findings, reference = source.lookup(client, kind, value)
        item.update(findings=findings, report_url=reference, status='mock' if mode == 'mock' else 'success')
        if name == 'urlscan' and findings.get('action') == 'scan' and findings.get('result_status') != 'complete':
            item.update(status='partial', error='Scan submitted; result not yet retrieved. Check result without submitting again.')
        elif name == 'urlscan' and not findings['recent_scans'] and mode == 'live':
            item['status'] = 'no_results'
        if name == 'urlscan' and findings['recent_scans'] and 'detail_error' in findings['recent_scans'][0] and mode == 'live':
            item.update(status='partial', error='Latest scan details unavailable; existing search hits preserved')
        if name == 'hybridanalysis' and not findings['reports'] and mode == 'live':
            item['status'] = 'no_results'
        if name == 'anyrun' and not any(findings['summary'].values()) and not any(
                v for k, v in findings.items() if k != 'summary') and mode == 'live':
            item['status'] = 'no_results'
        if name == 'apivoid' and mode == 'live':
            item['credits'] = 5 if kind == 'url' else 1
    except Outcome as exc:
        item.update(status=exc.status, error=str(exc))
    except requests.Timeout:
        item.update(status='timeout', error='Provider timed out')
    except requests.ConnectionError:
        item.update(status='request_failed', error='Could not connect to the provider. Check your connection and try again.')
    except (ValueError, KeyError, TypeError, AttributeError):
        item.update(status='invalid_response', error='Unexpected provider JSON structure')
    except Exception as exc:
        item.update(status='request_failed', error=type(exc).__name__)
    item['duration_ms'] = round((time.monotonic() - start) * 1000)
    return item


def run(value, mode='mock', enable=None, cache=None, urlscan_options=None):
    kind, value = identify(value)
    selected = set(SOURCES if enable is None else enable)
    from .urlscan_scan import options
    urlscan_options = options(urlscan_options, kind) if 'urlscan' in selected else {}
    if mode == 'mock' and not urlscan_options.get('visibility'):
        urlscan_options['visibility'] = 'private'
    if mode not in ('live', 'mock') or selected.difference(SOURCES):
        raise ValueError('Unknown mode or source')
    started = now()
    start = time.monotonic()
    with ThreadPoolExecutor(max_workers=5) as pool:
        hits = {k:v for k,v in (cache or {}).items() if k in selected and mode == 'live' and eligible(kind, value) and not (k == 'urlscan' and urlscan_options['action'] == 'scan')}
        jobs = {name: pool.submit(collect, name, kind, value, mode, selected, enable is not None, urlscan_options) for name in SOURCES if name not in hits}
        sources = {name: hits[name] if name in hits else jobs[name].result() for name in SOURCES}
    counts = Counter(item['status'] for item in sources.values())
    completed = counts['success'] + counts['no_results'] + counts['partial']
    relevant = len(selected) - counts['not_applicable']
    overall = 'mock' if mode == 'mock' else ('unavailable' if not completed else 'complete' if completed == relevant and not counts['partial'] else 'partial')
    return dict(schema_version='0.2', case_id='OSINT-' + uuid.uuid4().hex, mode=mode,
                indicator=dict(value=value, type=subtype(kind, value)),
                collection=dict(started_at=started, completed_at=now(), duration_seconds=round(time.monotonic()-start, 3),
                                overall_status=overall), sources=sources,
                summary=dict(sources_queried=sum(bool(i['requests']) for i in sources.values()),
                             sources_successful=counts['success'], sources_no_results=counts['no_results'],
                             sources_failed=sum(counts[s] for s in FAILURES),
                             cache_hits=len(hits), sources_partial=counts['partial'],
                             sources_skipped=sum(not i['requests'] and not i['cache_hit'] for i in sources.values()),
                             sources_requiring_license=counts['license_required'], by_status=dict(counts)),
                manual_evidence=[])
