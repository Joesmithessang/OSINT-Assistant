"""Each connector receives a scoped HTTP client and returns (findings, report URL)."""
import base64
import datetime as dt
import ipaddress
from dataclasses import dataclass
from urllib.parse import quote
from uuid import UUID
import re

from .indicators import subtype
from .rdap import lookup as rdap


def fields(obj, names):
    return {key: obj.get(key) for key in names.split()}


def vt(client, kind, value):
    route, gui = {'ip': ('ip_addresses', 'ip-address'), 'domain': ('domains', 'domain'),
                  'url': ('urls', 'url'), 'hash': ('files', 'file')}[kind]
    ident = base64.urlsafe_b64encode(value.encode()).decode().rstrip('=') if kind == 'url' else value
    raw = client('GET', 'https://www.virustotal.com/api/v3/' + route + '/' + quote(ident, safe=''),
                 headers={'x-apikey': client.key}, missing_ok=True)
    obj = raw['data']
    attr = obj['attributes']
    if not isinstance(attr, dict) or not attr:
        raise ValueError('Missing provider attributes')
    expected_type = {'ip': 'ip_address', 'domain': 'domain', 'url': 'url', 'hash': 'file'}[kind]
    if obj.get('type', expected_type) != expected_type:
        raise ValueError('Unexpected VirusTotal object type')
    reference = obj.get('id')
    if reference and kind == 'ip' and ipaddress.ip_address(reference) != ipaddress.ip_address(value):
        raise ValueError('VirusTotal IP differs from query')
    if reference and kind == 'domain' and reference.lower().rstrip('.') != value.lower().rstrip('.'):
        raise ValueError('VirusTotal domain differs from query')
    hash_type = {32: 'md5', 40: 'sha1', 64: 'sha256'}.get(len(value)) if kind == 'hash' else None
    if hash_type and attr.get(hash_type) and attr[hash_type].lower() != value:
        raise ValueError('VirusTotal hash differs from query')
    stats = attr.get('last_analysis_stats')
    if stats is not None and (not isinstance(stats, dict) or any(type(count) is not int or count < 0 for count in stats.values())):
        raise ValueError('Invalid VirusTotal detection counts')
    stats = stats or {}
    findings = fields(stats, 'malicious suspicious harmless undetected')
    findings.update(fields(attr, 'reputation last_analysis_date total_votes categories popular_threat_classification'))
    findings['last_analysis_stats'] = attr.get('last_analysis_stats')
    findings['last_analysis_at'] = None
    timestamp = attr.get('last_analysis_date')
    if type(timestamp) in (int, float):
        try:
            findings['last_analysis_at'] = dt.datetime.fromtimestamp(timestamp, dt.timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            pass
    engines = attr.get('last_analysis_results')
    findings['flagged_engines'] = None
    findings['engine_results'] = None
    if engines is not None:
        if not isinstance(engines, dict):
            raise ValueError('Invalid VirusTotal engine results')
        if any(not isinstance(result, dict) for result in engines.values()):
            raise ValueError('Invalid VirusTotal engine result')
        findings['engine_results'] = [dict(engine=engine, **fields(result, 'category result method'))
                                      for engine, result in engines.items()]
        findings['flagged_engines'] = [result for result in findings['engine_results']
                                       if result['category'] in ('malicious', 'suspicious')]
    if kind == 'hash':
        findings.update(fields(attr, 'md5 sha1 sha256 meaningful_name type_description size first_submission_date last_submission_date tags'))
    elif kind == 'domain':
        findings.update(fields(attr, 'registrar creation_date last_update_date last_dns_records last_dns_records_date last_https_certificate last_https_certificate_date popularity_ranks tags jarm'))
    elif kind == 'ip':
        findings.update(fields(attr, 'asn as_owner country network'))
    elif kind == 'url':
        findings.update(fields(attr, 'url title last_final_url last_http_response_code tags'))
    reference = reference or (value if kind != 'url' else None)
    if not reference:
        return findings, None
    return findings, 'https://www.virustotal.com/gui/' + gui + '/' + quote(reference, safe='')


def abuse(client, kind, value):
    raw = client('GET', 'https://api.abuseipdb.com/api/v2/check', headers={'Key': client.key},
                 params={'ipAddress': value, 'maxAgeInDays': 90})
    obj = raw['data']
    if ipaddress.ip_address(obj['ipAddress']) != ipaddress.ip_address(value):
        raise ValueError('Response IP differs from query')
    return fields(obj, 'ipAddress abuseConfidenceScore totalReports numDistinctUsers lastReportedAt isp usageType countryCode countryName isTor isWhitelisted domain hostnames'), 'https://www.abuseipdb.com/check/' + value


def apivoid(client, kind, value):
    is_url = kind == 'url'
    raw = client('POST', 'https://api.apivoid.com/v2/' + kind + '-reputation',
                 headers={'X-API-Key': client.key}, json={'url' if is_url else 'host': value})
    blocklist = raw['domain_blacklist' if is_url else 'blacklists']
    findings = fields(blocklist, 'detections engines_count detection_rate engines')
    findings.update(fields(raw, 'domain_parts server_details risk_score security_checks category'))
    return findings, None


def urlscan(client, kind, value):
    from .urlscan_scan import scan
    return scan(client, kind, value, getattr(client, 'visibility', None))


def hybrid(client, kind, value):
    payload = client('GET', 'https://hybrid-analysis.com/api/v2/search/hash',
                  headers={'api-key': client.key, 'User-Agent': 'Falcon Sandbox'}, params={'hash': value})
    if not isinstance(payload, dict) or not isinstance(payload.get('reports'), list) or not isinstance(payload.get('sha256s'), list):
        raise ValueError('Invalid hash search')
    hashes = payload['sha256s']
    if any(not isinstance(digest, str) or not re.fullmatch('[0-9a-fA-F]{64}', digest) for digest in hashes):
        raise ValueError('Invalid report hash')
    reports = []
    for row in payload['reports']:
        digest = row.get('sha256') or (hashes[0] if len(hashes) == 1 else None)
        if digest is not None and not re.fullmatch('[0-9a-fA-F]{64}', digest):
            raise ValueError('Invalid report hash')
        result = fields(row, 'id environment_id environment_description state error_type error_origin job_id verdict threat_score vx_family analysis_start_time hosts domains mitre_attcks signatures')
        result['sha256'] = digest
        result['report_url'] = 'https://hybrid-analysis.com/sample/' + digest if digest else None
        reports.append(result)
    return {'sha256s': hashes, 'reports': reports}, 'https://hybrid-analysis.com/sample/' + hashes[0] if len(hashes) == 1 else None


def anyrun(client, kind, value):
    field = subtype(kind, value) if kind == 'hash' else {'url':'url', 'domain':'domainName', 'ip':'destinationIP'}[kind]
    escaped = value.replace('\\', '\\\\').replace('"', '\\"')
    raw = client('POST', 'https://api.any.run/v1/intelligence/api/search',
                 headers={'Authorization': 'API-KEY ' + client.key}, json={'query': f'{field}:"{escaped}"'})
    if not isinstance(raw['summary'], dict) or not isinstance(raw['sourceTasks'], list):
        raise ValueError('Invalid TI Lookup summary')
    findings = fields(raw, 'summary sourceTasks relatedDNS relatedURLs destinationIP relatedFiles destinationPort')
    return findings, None


@dataclass(frozen=True)
class Source:
    kinds: tuple
    lookup: object = None
    keys: tuple = ()
    timeout: int = 15
    fallback: str = 'manual_lookup_required'
    manual: bool = True


WEB = ('url', 'domain')
NETWORK = ('ip', *WEB)
ALL = (*NETWORK, 'hash')
REGISTRY = {
    'rdap': Source(NETWORK, rdap),
    'virustotal': Source(ALL, vt, ('VIRUSTOTAL_API_KEY', 'VT_API_KEY')),
    'abuseipdb': Source(('ip',), abuse, ('ABUSEIPDB_API_KEY',)),
    'apivoid': Source(WEB, apivoid, ('APIVOID_API_KEY',), 65, manual=False),
    'urlvoid': Source(WEB),
    'ipvoid': Source(('ip',)),
    'sucuri': Source(WEB),
    'urlscan': Source(NETWORK, urlscan, ('URLSCAN_API_KEY',)),
    'bluecoat': Source(WEB),
    'paloalto': Source(NETWORK),
    'centralops': Source(NETWORK),
    'whois': Source(NETWORK),
    'hybridanalysis': Source(('hash',), hybrid, ('HYBRID_ANALYSIS_API_KEY',)),
    'anyrun': Source(ALL, anyrun, ('ANYRUN_API_KEY',), fallback='license_required'),
}
