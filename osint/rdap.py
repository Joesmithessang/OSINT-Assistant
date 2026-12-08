"""Authoritative registry registration data using IANA RDAP bootstrap registries."""
import datetime as dt
import ipaddress
import json
import socket
import requests
import threading
import time
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

import tldextract

from .errors import Outcome

EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=False)
BOOTSTRAP_ROOT = 'https://data.iana.org/rdap/'
BOOTSTRAP_TTL = 86400
_bootstrap_cache = {}
_bootstrap_lock = threading.Lock()


def target_for(kind, value):
    host = urlsplit(value).hostname if kind == 'url' else value
    host = host.rstrip('.').lower()
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        parts = EXTRACT(host)
        if parts.suffix == host:
            raise Outcome('not_applicable', 'A public suffix alone has no registrant domain to look up')
        # Unknown suffixes are queried exactly, avoiding guesses about ownership boundaries.
        target = parts.top_domain_under_public_suffix or host
        return 'domain', target
    return 'ip', str(address)


def https_bases(services):
    bases = []
    for _, urls in services:
        for base in urls:
            parsed = urlsplit(base)
            if (parsed.scheme == 'https' and parsed.hostname and not parsed.username
                    and not parsed.password and parsed.port in (None, 443)
                    and not parsed.query and not parsed.fragment):
                bases.append(base.rstrip('/') + '/')
    return bases


def bootstrap(client, family):
    source_url = BOOTSTRAP_ROOT + family + '.json'
    synthetic = getattr(client, 'mock', False)
    with _bootstrap_lock:
        cached = _bootstrap_cache.get(family)
        if not synthetic and cached and time.monotonic() - cached[0] < BOOTSTRAP_TTL:
            return cached[1], dict(cached[2], cache_hit=True)
        raw = client('GET', source_url)
        if not isinstance(raw, dict) or not isinstance(raw.get('services'), list):
            raise ValueError('Invalid bootstrap registry')
        for service in raw['services']:
            if (not isinstance(service, list) or len(service) != 2
                    or not all(isinstance(items, list) and all(isinstance(v, str) for v in items) for items in service)):
                raise ValueError('Invalid bootstrap service')
        metadata = dict(source_url=source_url, publication=raw.get('publication'),
                        retrieved_at=dt.datetime.now(dt.timezone.utc).isoformat(), cache_hit=False)
        if not synthetic:
            _bootstrap_cache[family] = (time.monotonic(), raw, metadata)
        return raw, metadata


def select_service(services, kind, target):
    best_length = -1
    selected = []
    address = ipaddress.ip_address(target) if kind == 'ip' else None
    for identifiers, urls in services:
        for identifier in identifiers:
            if address is not None:
                network = ipaddress.ip_network(identifier)
                matched = address in network
                length = network.prefixlen
            else:
                suffix = identifier.lower().rstrip('.')
                matched = target == suffix or target.endswith('.' + suffix)
                length = len(suffix.split('.'))
            if matched and length > best_length:
                best_length = length
                selected = https_bases([[identifiers, urls]])
    if not selected:
        raise Outcome('unsupported', 'No authoritative HTTPS RDAP service found in IANA bootstrap')
    return selected[0]


def entity_summary(entity):
    values = {}
    vcard = entity.get('vcardArray')
    if isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list):
        for prop in vcard[1]:
            if isinstance(prop, list) and len(prop) >= 4 and prop[0] in ('fn', 'org', 'kind'):
                values[prop[0]] = prop[3]
    roles = entity.get('roles') or []
    # Keep registrar names and organization entities, omitting personal contact fields.
    name = values.get('fn') if 'registrar' in roles or values.get('kind') == 'org' else None
    contact = {'email': [], 'tel': [], 'contact-uri': []}
    if 'abuse' in roles and isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list):
        for prop in vcard[1]:
            if isinstance(prop, list) and len(prop) >= 4 and prop[0] in contact:
                contact[prop[0]].append(prop[3])
    return dict(handle=entity.get('handle'), roles=roles, name=name,
                organization=values.get('org'), public_ids=entity.get('publicIds'),
                abuse_email=contact['email'] or None, abuse_phone=contact['tel'] or None,
                contact_url=contact['contact-uri'] or None)


def flatten_entities(entities, depth=0):
    if depth > 8:
        return []
    rows = []
    for entity in entities[:100]:
        if not isinstance(entity, dict):
            continue
        rows.append(entity_summary(entity))
        children = entity.get('entities')
        if isinstance(children, list):
            rows.extend(flatten_entities(children, depth + 1))
        if len(rows) >= 500:
            return rows[:500]
    return rows


def registrar_url(raw, target):
    for link in raw.get('links') or []:
        if not isinstance(link, dict) or link.get('rel') != 'related' or link.get('type') != 'application/rdap+json':
            continue
        url = link.get('href', '')
        try:
            parsed = urlsplit(url)
            if (parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password
                    or parsed.port not in (None, 443) or parsed.query or parsed.fragment
                    or not unquote(parsed.path).lower().rstrip('/').endswith('/domain/' + target.lower())):
                continue
            addresses = socket.getaddrinfo(parsed.hostname, 443, type=socket.SOCK_STREAM)
            if not addresses or not all(ipaddress.ip_address(row[4][0]).is_global for row in addresses):
                continue
            return url
        except (ValueError, OSError):
            continue
    return None


def normalize(raw, kind, target, collected_at=None):
    if not isinstance(raw, dict):
        raise ValueError('Expected RDAP object')
    expected = 'domain' if kind == 'domain' else 'ip network'
    if raw.get('objectClassName') != expected:
        raise ValueError('Unexpected RDAP object class')
    if kind == 'domain':
        if raw.get('ldhName', '').lower().rstrip('.') != target:
            raise ValueError('RDAP domain does not match query')
    else:
        address = ipaddress.ip_address(target)
        start = ipaddress.ip_address(raw['startAddress'])
        end = ipaddress.ip_address(raw['endAddress'])
        if start.version != address.version or end.version != address.version or not start <= address <= end:
            raise ValueError('RDAP network does not contain query IP')
    events = raw.get('events') or []
    entities = raw.get('entities') or []
    if not isinstance(events, list) or not isinstance(entities, list):
        raise ValueError('Invalid RDAP events or entities')
    dates = {}
    kept_events = []
    for event in events:
        action, date = event.get('eventAction'), event.get('eventDate')
        kept_events.append(dict(action=action, date=date))
        # Preserve all dates below. The first matching event drives the display fields.
        dates.setdefault(action, date)
    created = dates.get('registration')
    now = collected_at or dt.datetime.now(dt.timezone.utc)
    age = None
    if kind == 'domain' and created:
        try:
            created_at = dt.datetime.fromisoformat(created.replace('Z', '+00:00'))
            if created_at.tzinfo and created_at <= now:
                age = (now - created_at).days
        except (ValueError, TypeError):
            pass
    summarized = flatten_entities(entities)
    findings = dict(
        lookup_type=kind, queried_resource=target, handle=raw.get('handle'),
        registered_domain=(raw.get('ldhName') or raw.get('unicodeName')) if kind == 'domain' else None,
        created_at=created, updated_at=dates.get('last changed'), expires_at=dates.get('expiration'),
        domain_age_days=age, age_calculated_at=now.isoformat() if age is not None else None,
        registrar=[entity for entity in summarized if 'registrar' in entity['roles']] or None,
        registered_entities=[entity for entity in summarized if 'registrant' in entity['roles']] or None,
        entities=summarized or None,
        abuse_contacts=[entity for entity in summarized if 'abuse' in entity['roles']] or None,
        links=raw.get('links'), port43=raw.get('port43'), unicode_name=raw.get('unicodeName'),
        status=raw.get('status'),
        nameservers=[row.get('ldhName') or row.get('unicodeName') for row in raw['nameservers']] if isinstance(raw.get('nameservers'), list) else None,
        dnssec=raw.get('secureDNS'), events=kept_events or None,
        notices=raw.get('notices'), remarks=raw.get('remarks'), redacted=raw.get('redacted'),
    )
    if kind == 'ip':
        findings.update(network_name=raw.get('name'), start_address=raw['startAddress'],
                        end_address=raw['endAddress'], ip_version=raw.get('ipVersion'),
                        network_type=raw.get('type'), registration_country=raw.get('country'),
                        parent_handle=raw.get('parentHandle'), cidr_blocks=raw.get('cidr0_cidrs'))
    return findings


def lookup(client, kind, value):
    query_kind, target = target_for(kind, value)
    family = 'dns' if query_kind == 'domain' else 'ipv' + str(ipaddress.ip_address(target).version)
    registry, metadata = bootstrap(client, family)
    base = select_service(registry['services'], query_kind, target)
    url = base + query_kind + '/' + quote(target, safe=':')
    # Only IANA-listed HTTPS service bases can receive redirects.
    entry = getattr(client, 'entry', None)
    if entry is not None:
        entry['report_url'] = url
        entry['bootstrap'] = metadata
    raw = client('GET', url, headers={'Accept': 'application/rdap+json'},
                 missing_ok=True, redirect_bases=https_bases(registry['services']))
    findings = normalize(raw, query_kind, target)
    findings['bootstrap'] = metadata
    findings['query_scope'] = 'Authoritative registry record'
    registry_url = getattr(client, 'last_url', url)
    findings['record_url'] = registry_url
    if query_kind == 'domain':
        related = registrar_url(raw, target)
        findings['registrar_lookup'] = dict(status='not_available', message='No usable registrar RDAP referral in the registry record.')
        if related and related != registry_url:
            try:
                registrar_raw = client('GET', related, headers={'Accept': 'application/rdap+json'}, missing_ok=True)
                registrar_record = normalize(registrar_raw, 'domain', target)
                registrar_record['record_url'] = related
                findings['registrar_record'] = registrar_record
                findings['registrar_lookup'] = dict(status='success', url=related)
                findings['query_scope'] = 'Registry and registrar records (kept separately)'
            except (Outcome, ValueError, KeyError, TypeError, requests.RequestException) as exc:
                findings['registrar_lookup'] = dict(status=getattr(exc, 'status', 'unavailable'), url=related,
                    message='Registrar enrichment unavailable; registry evidence retained.')
    return findings, registry_url


def mock_response(url):
    """Synthetic transport for the offline demo; follows the normal normalization path."""
    fixture_dir = Path(__file__).with_name('fixtures')
    if url.startswith(BOOTSTRAP_ROOT):
        family = url.rsplit('/', 1)[-1].removesuffix('.json')
        identifiers = {'dns': ['org', 'com', 'net', 'uk', 'example'],
                       'ipv4': ['0.0.0.0/0'], 'ipv6': ['::/0']}[family]
        return {'services': [[identifiers, ['https://rdap.fixture.example/']]], 'publication': '2026-01-01T00:00:00Z'}
    target = unquote(url.rsplit('/', 1)[-1])
    if '/domain/' in url:
        raw = json.loads((fixture_dir / 'rdap_domain.json').read_text())
        raw['ldhName'] = target
        return raw
    raw = json.loads((fixture_dir / 'rdap_ip.json').read_text())
    raw.update(startAddress=target, endAddress=target,
               ipVersion='v' + str(ipaddress.ip_address(target).version))
    return raw
