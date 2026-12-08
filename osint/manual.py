"""Versioned provider entry templates and ordinary report links; no browser driver."""
import hashlib
import re
from urllib.parse import quote


def field(key, label, kind='text', kinds=None):
    return dict(key=key, label=label, type=kind, kinds=kinds)


TEMPLATES = {
    'virustotal': [field('malicious','Malicious','count'), field('suspicious','Suspicious','count'),
        field('harmless','Harmless','count'), field('undetected','Undetected','count'),
        field('total_engines','Total security vendors (ratio denominator)','count'),
        field('last_analysis_at','Last Analysis Date'), field('reputation','Community Score','integer'),
        field('categories','Categories','multiline'), field('engine_results',"Security vendors' analysis",'multiline'),
        field('registrar','Registrar',kinds=['domain','url']), field('last_dns_records','Last DNS Records','multiline',['domain','url']),
        field('asn','ASN',kinds=['ip']), field('as_owner','AS Owner',kinds=['ip']),
        field('type_description','File Type',kinds=['hash']), field('size','Size (bytes)','count',['hash'])],
    'urlscan': [dict(field('summary','Summary','multiline'), hint='Paste the complete Summary from the scan report, including TLS certificate, scan counts, urlscan.io Verdict and Live information. All text is included in the note.')],
    'abuseipdb': [dict(field('report_text','Enter AbuseIPDB report','multiline'), hint='Copy the IP report card in one selection: activity, score, reports/reporters, whitelist and ISP/location details. Review the extracted values below before saving.')],
    'ipvoid': [field('detections','Detections','count'), field('engines_count','Engines checked','count'),
        field('risk_score','Risk Score','percent'), field('blacklists','Blacklist findings','multiline'),
        field('isp','ISP'), field('asn','ASN'), field('country','Country')],
    'rdap': [field('registrar','Registrar'), field('organization','Organization'), field('created_at','Registration'),
        field('updated_at','Last changed'), field('expires_at','Expiration'), field('status','Status','multiline'),
        field('nameservers','Nameservers','multiline'), field('network','Network')],
    'centralops': [field('canonical_name','canonical name'), field('addresses','addresses','multiline'),
        field('domain_whois','Domain Whois record','multiline'), field('network_whois','Network Whois record','multiline'),
        field('dns_records','DNS records','multiline')],
    'bluecoat': [dict(field('categories','Current Categorization','multiline'), hint='For example: Finance. Copy all categories as displayed.'),
        dict(field('last_reviewed','Last Time Rated/Reviewed'), hint='For example: > 7 days.')],
    'paloalto': [dict(field('categories','Categories','multiline'), hint='For example: Financial-Services. Copy all categories as displayed.'),
        dict(field('risk_level','Risk Level'), hint='For example: Low-Risk.')],
    'sucuri': [dict(field('malware','Malware scan result','multiline'), hint="Copy the heading and explanation, e.g. No Malware Found / Our scanner didn't detect any malware."),
        dict(field('blacklist','Blacklist status','multiline'), hint='Copy the heading and count, e.g. Site is not Blacklisted / 9 Blacklists checked.'),
        *[dict(field(key,label,'multiline'), group='Site details') for key,label in [
            ('redirects_to','Redirects to'),('ip','IP address'),('cdn','CDN'),('running_on','Running on'),
            ('cms','CMS'),('powered_by','Powered by'),('risk_level','Security risk')]]],
    'apivoid': [field('detections','Detections','count'), field('engines_count','Engines checked (ratio denominator)','count'), field('risk_score','Risk Score','percent'),
        field('blacklists','Blacklist Report','multiline'), field('ip','IP Address'), field('country','Country')],
    'hybridanalysis': [field('verdict','Verdict'), field('threat_score','Threat Score','percent'),
        field('environment','Analysis Environment'), field('analysis_time','Analysis Date'),
        field('indicators','Indicators','multiline'), field('mitre','MITRE ATT&CK','multiline')],
    'anyrun': [field('verdict','Verdict'), field('tags','Tags','multiline'),
        field('processes','Processes','multiline'), field('dns','DNS Requests','multiline'),
        field('connections','Connections','multiline'), field('http','HTTP Requests','multiline')],
}


TEMPLATES['whois'] = TEMPLATES['centralops']

TEMPLATES['urlvoid'] = [dict(field('detections_counts','Detections Counts'), hint='Copy the ratio, e.g. 0/36.'),
    *[dict(field(key,label,'multiline'), group='Report Summary') for key,label in [
        ('website_address','Website Address'),('first_seen','First Seen'),('last_analysis','Last Analysis'),
        ('domain_registration','Domain Registration'),('domain_information','Domain Information'),
        ('ip','IP Address'),('reverse_dns','Reverse DNS'),('asn','ASN'),('server_location','Server Location'),
        ('coordinates',r'Latitude\Longitude'),('city','City'),('region','Region')]]]


VT_URL_FIELDS = [
    dict(field('last_analysis_at', 'Last Analysis Date'), required=True, hint='Copy the displayed value, e.g. 1 day ago.'),
    dict(field('vendors_analysis', 'Vendors Analysis', 'multiline'), required=True, hint='Paste the vendor ratio/sentence and any detected-files statement, on separate lines.'),
    dict(field('final_url', 'Final URL'), hint='Summary > URL Overview. Leave blank if shown as –.'),
    dict(field('domain', 'Domain'), hint='For example: apirequestaccess.com'),
    dict(field('serving_ip', 'Serving IP'), hint='Include the displayed country, e.g. 151.240.151.76 GERMANY.'),
    dict(field('current_status_code', 'Current Status Code', 'count'), hint='For example: 404. Leave blank if unavailable.'),
    dict(field('category', 'Category', 'multiline'), hint='Copy all category labels, including provider attribution where shown.'),
    dict(field('tags', 'Tags', 'multiline'), hint='Copy tags from URL Overview; leave blank if shown as –.'),
]

FILE_DETECTIONS = re.compile(r'(?:At least\s+)?\d+\s+detected files? communicating with this (?:domain|IP(?: address)?)[.]?', re.I)


def vendor_ratio(value):
    text = value or ''
    remaining = FILE_DETECTIONS.sub('', text).strip(' \t\r\n|')
    if not remaining and FILE_DETECTIONS.search(text):
        return None, None
    match = re.fullmatch(r'\s*(\d+)\s*/\s*(\d+)(?:\s+security vendors? flagged this (?:URL|domain|IP(?: address)?|file) as malicious[.]?)?\s*', remaining, re.I)
    if not match:
        raise ValueError('Paste a vendor ratio/sentence, optionally with the detected-files statement on a separate line')
    numerator, denominator = map(int, match.groups())
    if denominator <= 0 or numerator > denominator or denominator > 2**53 - 1:
        raise ValueError('Invalid Vendors Analysis ratio')
    return numerator, denominator


def parse_ip_details(text):
    labels = {'isp':'isp', 'usage type':'usageType', 'asn':'asn', 'hostname(s)':'hostnames',
              'hostnames':'hostnames', 'domain name':'domain', 'country':'country', 'city':'city'}
    result, current = {}, None
    for line in (text or '').splitlines():
        line = line.strip()
        if not line:
            continue
        label, separator, value = line.partition(':')
        key = labels.get(label.strip().lower())
        if key:
            current = key
            if separator and value.strip():
                result[key] = (result.get(key, '') + '\n' + value.strip()).strip()
        elif current:
            result[current] = (result.get(current, '') + '\n' + line).strip()
    return result


def template(source, kind, version=None):
    if source == 'virustotal' and kind == 'url' and version != '1.1':
        return VT_URL_FIELDS
    if source == 'virustotal' and version not in ('1.1', '1.2'):
        common = [VT_URL_FIELDS[0], dict(VT_URL_FIELDS[1], hint='Paste the vendor ratio/sentence and any detected-files statement, on separate lines.')]
        if kind in ('ip', 'hash'):
            common.append(dict(field('basic_properties', 'Basic Properties', 'multiline'), hint='Optional: paste the relevant properties as displayed.'))
        common.append(dict(field('categories', 'Categories', 'multiline'), hint='Optional: paste relevant categories as displayed.'))
        return common
    return [f for f in TEMPLATES[source] if not f['kinds'] or kind in f['kinds']]


def validate_fields(source, kind, values, version=None, review_status="recorded"):
    if not isinstance(values, dict):
        raise ValueError('Structured findings must be an object')
    new_vt = source == 'virustotal' and (version in ('1.2', '1.3') or 'vendors_analysis' in values)
    selected_version = ('1.2' if kind == 'url' and version != '1.3' else '1.3') if new_vt else '1.1'
    definitions = {f['key']: f for f in template(source, kind, selected_version)}
    # Accept stored legacy keys without displaying redundant fields in new forms.
    legacy = {'urlvoid': [('detections','count'),('engines_count','count'),('risk_score','percent'),('blacklists','multiline'),('country','text')], 'sucuri': [('software','multiline'),('issues','multiline')]}
    for key, value_type in legacy.get(source, []):
        if key in values: definitions[key] = field(key, key, value_type)
    if set(values) - definitions.keys():
        raise ValueError('Unknown field for this provider or indicator type')
    result = {}
    for key, definition in definitions.items():
        value = values.get(key)
        if value is None or value == '':
            result[key] = None
        elif definition['type'] in ('count', 'integer', 'percent'):
            if type(value) is not int or abs(value) > 2**53 - 1:
                raise ValueError('Enter a whole number for ' + definition['label'])
            if definition['type'] != 'integer' and value < 0 or definition['type'] == 'percent' and value > 100:
                raise ValueError('Number outside allowed range for ' + definition['label'])
            result[key] = value
        elif not isinstance(value, str) or len(value) > (30000 if source in ('urlscan','abuseipdb') else 12000):
            raise ValueError('Enter text up to ' + ('30,000' if source in ('urlscan','abuseipdb') else '12,000') + ' characters for ' + definition['label'])
        else:
            result[key] = value.strip() or None
    if source == 'urlvoid' and result.get('detections_counts'):
        vendor_ratio(result['detections_counts'])
    if source == 'abuseipdb':
        from .abuseipdb_manual import parse_report
        parsed = parse_report(result.get('report_text') or '')
        result.update(parsed['fields'])
        result['parse_warnings'] = parsed['warnings']
    if new_vt:
        if review_status == 'recorded':
            for key in ('last_analysis_at', 'vendors_analysis'):
                if not result.get(key) or result[key].strip() in ('-', '–'):
                    raise ValueError(definitions[key]['label'] + ' is required')
        if result.get('vendors_analysis'):
            vendor_ratio(result['vendors_analysis'])
        if result.get('current_status_code') is not None and not 100 <= result['current_status_code'] <= 599:
            raise ValueError('Current Status Code must be between 100 and 599')
    numerator, denominator = ('malicious','total_engines') if source == 'virustotal' else ('detections','engines_count')
    if source in ('virustotal','apivoid','urlvoid','ipvoid') and result.get(numerator) is not None and result.get(denominator) is not None:
        if result[numerator] > result[denominator]:
            raise ValueError('Detection count cannot exceed the denominator')
    return result


def report_link(source, kind, value):
    encoded = quote(value, safe='')
    landing = {'whois':'https://lookup.icann.org/', 'ipvoid':'https://www.ipvoid.com/ip-blacklist-check/', 'rdap':'https://lookup.icann.org/', 'centralops':'https://centralops.net/co/',
        'bluecoat':'https://sitereview.bluecoat.com/', 'paloalto':'https://urlfiltering.paloaltonetworks.com/',
        'sucuri':'https://sitecheck.sucuri.net/', 'apivoid':'https://www.apivoid.com/', 'urlvoid':'https://www.urlvoid.com/',
        'anyrun':'https://app.any.run/'}
    if source == 'virustotal':
        route = {'domain':'domain','ip':'ip-address','hash':'file','url':'url'}[kind]
        ident = hashlib.sha256(value.encode()).hexdigest() if kind == 'url' else encoded
        return dict(url=f'https://www.virustotal.com/gui/{route}/{ident}', direct=True)
    if source == 'abuseipdb':
        return dict(url='https://www.abuseipdb.com/check/' + encoded, direct=True)
    if source == 'urlscan':
        # The submission form decodes the location hash into its URL input.
        from .urlscan_scan import scan_target
        return dict(url='https://urlscan.io/#' + quote(scan_target(kind, value), safe=''), direct=True)
    if source == 'hybridanalysis':
        return dict(url='https://hybrid-analysis.com/sample/' + encoded, direct=True)
    return dict(url=landing[source], direct=False)
