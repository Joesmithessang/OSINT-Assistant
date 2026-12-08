"""Deterministic OSINT notes and lossless, long-form CSV of collected JSON."""
import csv
import datetime as dt
from urllib.parse import urlsplit, urlunsplit
import io
import ipaddress
import json
import re

from .brief import summarize
from .manual import vendor_ratio, FILE_DETECTIONS

NOTE_TEMPLATE_VERSION = '1.9'
LABELS = {'rdap':'Registration (RDAP)', 'virustotal':'VirusTotal', 'urlscan':'URLScan',
          'abuseipdb':'AbuseIPDB', 'ipvoid':'IPVoid', 'apivoid':'API Void', 'urlvoid':'URLVoid', 'sucuri':'Sucuri', 'bluecoat':'Symantec Bluecoat',
          'paloalto':'Palo Alto (URL Filtering)', 'centralops':'CentralOps', 'whois':'WHOIS / Domain Lookup', 'hybridanalysis':'Hybrid Analysis', 'anyrun':'ANY.RUN'}


def leaves(value, path=''):
    """JSON Pointer paths preserve nested fields, array indices and empty containers."""
    if isinstance(value, dict) and value:
        for key, child in value.items():
            yield from leaves(child, path + '/' + str(key).replace('~','~0').replace('/','~1'))
    elif isinstance(value, list) and value:
        for index, child in enumerate(value):
            yield from leaves(child, path + '/' + str(index))
    else:
        yield path, value


def csv_cell(value):
    text = str(value)
    # Metadata columns can contain untrusted text. Leaf values are JSON encoded,
    # so strings already begin with a literal quote rather than a formula prefix.
    if text.lstrip(' \t\r\n').startswith(('=', '+', '-', '@')) or text.startswith(('\t','\r','\n')):
        return "'" + text
    return text


def evidence_csv(reports):
    output = io.StringIO(newline='')
    writer = csv.writer(output)
    writer.writerow(['event_ref','collection_id','indicator','mode','source','provenance','json_pointer','value_type','value_json'])
    for report in reports:
        for path, value in leaves(report):
            parts = path.split('/')
            source, provenance = '', 'collection_metadata'
            if len(parts) > 2 and parts[1] == 'sources':
                source = parts[2].replace('~1','/').replace('~0','~')
                provenance = ('synthetic_api' if report['mode'] == 'mock' else 'provider_api') if len(parts)>3 and parts[3]=='findings' else 'source_metadata'
            elif len(parts) > 2 and parts[1] == 'manual_evidence':
                source = report['manual_evidence'][int(parts[2])]['source']
                provenance = 'analyst_manual'
            kind = 'null' if value is None else 'boolean' if isinstance(value,bool) else 'number' if isinstance(value,(int,float)) else 'object' if isinstance(value,dict) else 'array' if isinstance(value,list) else 'string'
            row = [report.get('event_ref') or '', report['case_id'], report['indicator']['value'],report['mode'],
                   source,provenance,path,kind,json.dumps(value,ensure_ascii=False,allow_nan=False)]
            # JSON numbers remain numbers, including negative scores. Only string
            # metadata needs formula escaping; value_json is a JSON literal.
            writer.writerow([csv_cell(cell) for cell in row[:-1]] + [row[-1]])
    return output.getvalue()


def short(value, limit=200):
    if value is None:
        return 'unavailable'
    text = str(value) if isinstance(value,str) else json.dumps(value,ensure_ascii=False)
    text = re.sub(r'\s+', ' ', text).strip()
    # Strip directional/format controls so provider text cannot reorder labels.
    text = ''.join(c for c in text if not (0x202a <= ord(c) <= 0x202e or 0x2066 <= ord(c) <= 0x2069))
    return text if len(text) <= limit else text[:limit] + '... [excerpt; full value in JSON]'


def readable_api_date(value):
    if not isinstance(value, str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})', value):
        return value
    try:
        stamp = dt.datetime.fromisoformat(value.replace('Z', '+00:00')).astimezone(dt.timezone.utc)
        months = ('Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec')
        return f'{stamp.day} {months[stamp.month - 1]} {stamp.year}, {stamp.hour:02d}:{stamp.minute:02d} UTC'
    except ValueError:
        return value


def readable_api_values(value):
    if isinstance(value, dict):
        return {key: readable_api_values(child) for key, child in value.items()}
    if isinstance(value, list):
        return [readable_api_values(child) for child in value]
    return readable_api_date(value)


def note_value(value):
    """Readable punctuation for structured note values; evidence stays unchanged."""
    if isinstance(value, (list, tuple)):
        return '[' + ', '.join(note_value(item) for item in value if item is not None) + ']'
    if isinstance(value, dict):
        return '(' + '; '.join(str(key) + ': ' + note_value(item) for key,item in value.items() if item is not None) + ')'
    if isinstance(value, bool):
        return 'Yes' if value else 'No'
    return short(value, 12000)


def pairs(data, definitions):
    return '; '.join(label + ': ' + note_value(data[key]) for key,label in definitions
                     if data.get(key) is not None and data[key] != '' and data[key] != [] and data[key] != {})


def defang(value, kind):
    if kind == 'url':
        parsed = urlsplit(value)
        host = parsed.netloc.replace('.', '[.]').replace(':','[:]')
        return urlunsplit((parsed.scheme.replace('http','hxxp'),host,parsed.path,parsed.query,parsed.fragment)).replace('://','[:]//',1)
    return value.replace('.', '[.]') if kind in ('domain','ipv4','ipv6','ip') else value


def observed_date(value, reference):
    if value is None:
        return 'unavailable'
    try:
        date = dt.datetime.fromisoformat(str(value).replace('Z','+00:00'))
        end = dt.datetime.fromisoformat(reference.replace('Z','+00:00'))
        if date.tzinfo is None or end.tzinfo is None:
            return short(value)
        days = (end-date).days
        age = f'{days} days before observation' if days >= 0 else 'later than observation; review timestamp'
        return short(value) + ' (' + age + ')'
    except (TypeError, ValueError, OverflowError):
        return short(value) + ' (as displayed)'


def ratio(numerator, denominator, noun):
    valid = lambda v: type(v) is int and v >= 0
    if valid(numerator) and valid(denominator) and denominator > 0 and numerator <= denominator:
        return f'({numerator}/{denominator}) {noun}'
    return f'{noun}: {short(numerator)}; total: {short(denominator)} (ratio unavailable)'


def scan_verdict(value):
    if not isinstance(value,dict): return 'Unavailable'
    if value.get('malicious') is True: return 'Malicious'
    if value.get('hasVerdicts') is False: return 'No classification'
    if value.get('malicious') is False and value.get('categories') == []: return 'No classification'
    return 'Unavailable'


def source_lines(source, f, reference, manual=False):
    if not manual:
        f = readable_api_values(f)
    if not f or not any(v is not None for v in f.values()):
        return ['No structured findings recorded.']
    if source == 'virustotal':
        stats = f.get('last_analysis_stats')
        total = f.get('total_engines') if manual else None
        if not manual and isinstance(stats,dict) and all(key in stats for key in ('malicious','suspicious','harmless','undetected')) and all(type(v) is int and v >= 0 for v in stats.values()):
            total = sum(stats.values())
        line = ratio(f.get('malicious'),total,'malicious detections')
        line += ' | Suspicious - ' + short(f.get('suspicious'))
        line += ' | Last Analysis Date - ' + (observed_date(f.get('last_analysis_at'),reference) if manual else short(f.get('last_analysis_at')))
        if f.get('reputation') is not None: line += ' | Community Score - ' + short(f['reputation'])
        extra = pairs(f,[('categories','Categories'),('registrar','Registrar'),('as_owner','AS Owner'),('type_description','File Type')])
        return [line] + ([extra] if extra else [])
    if source == 'urlscan':
        if manual and f.get('summary'):
            return f['summary'].strip().splitlines()
        if manual:
            lines = ['(' + short(f.get('verdict')) + ')']
            metrics = [f.get(k) for k in ('contacted_ips','contacted_countries','contacted_domains','http_transactions')]
            page = dict(ip=f.get('ip'),country=f.get('country'),asn=f.get('asn'),asnname=f.get('asnname'),domain=f.get('main_domain'))
            tls = dict(issuer=f.get('tls_issuer'),issued=f.get('tls_valid_from'),validity=f.get('tls_validity'))
            scan_time = f.get('scan_time')
        else:
            scans = f.get('recent_scans') or []
            if not scans: return ['Scan submitted; result not yet retrieved.'] if f.get('action') == 'scan' else ['No matching existing scans returned; no new scan submitted.']
            scan = scans[0]; page = scan.get('page') or {}; stats = scan.get('stats') or {}; contacted = scan.get('contacted') or {}
            lines = ['(' + scan_verdict((scan.get('verdicts') or {}).get('urlscan')) + ')']
            def count(stat,key):
                value = stats.get(stat)
                return value if type(value) is int else len(contacted[key]) if isinstance(contacted.get(key),list) else None
            transactions = scan.get('http_transactions')
            if transactions is None and type(stats.get('requests')) is int: transactions = stats['requests']
            metrics = [count('uniqIPs','ips'),count('uniqCountries','countries'),count('uniqDomains','domains'),transactions]
            tls = dict(issuer=page.get('tlsIssuer'),issued=page.get('tlsValidFrom'),validity=str(page['tlsValidDays'])+' days' if page.get('tlsValidDays') is not None else None)
            scan_time = (scan.get('task') or {}).get('time')
        verdict = lines[0].strip('()')
        lines = []
        if all(type(v) is int for v in metrics):
            lines.append(f'This website contacted {metrics[0]} IPs in {metrics[1]} countries across {metrics[2]} domains to perform {metrics[3]} HTTP transactions.')
        elif any(v is not None for v in metrics):
            lines.append(' | '.join(label + ' - ' + short(v) for label,v in zip(('Contacted IPs','Countries','Domains','HTTP transactions'),metrics) if v is not None))
        main = 'The main IP is ' + str(page['ip']) if page.get('ip') else ''
        location = ', '.join(str(v) for v in (page.get('city'),page.get('country_name') or page.get('country')) if v)
        if location and main: main += ', located in ' + location
        if page.get('asnname') and main: main += ' and belongs to ' + str(page['asnname'])
        if main: main += '.'
        if page.get('domain'): main += ' The main domain is ' + str(page['domain']) + '.'
        if not manual and page.get('umbrellaRank') is not None:
            main += ' The Cisco Umbrella rank of the primary domain is ' + str(page['umbrellaRank']) + '.'
        if main: lines.append(main.strip())
        # API age is domain metadata, not the age of an IP or this scan.
        domain = page.get('domain')
        try:
            ipaddress.ip_address(domain)
            domain = None
        except (ValueError, TypeError):
            pass
        days = page.get('domainAgeDays')
        if not manual and domain and type(days) is int and days > 0:
            lines.append(f'Domain age: {days:,} days (at scan time)')
        if any(value is not None for value in tls.values()):
            certificate = 'TLS certificate:'
            if tls.get('issuer'): certificate += ' Issued by ' + str(tls['issuer'])
            if tls.get('issued'): certificate += ' on ' + str(tls['issued'])
            if tls.get('validity'): certificate += '. Valid for: ' + str(tls['validity']) + '.'
            lines.append(certificate)
        lines.append('urlscan.io Verdict: ' + verdict)
        if manual:
            if f.get('domain_age') is not None: lines.append('Domain age (as displayed): ' + short(f['domain_age']))
            if f.get('scan_count') is not None: lines.append('Times scanned on URLScan (as displayed): ' + short(f['scan_count']))
            live = pairs(f,[('google_safe_browsing','Google Safe Browsing'),('current_dns_a','Current DNS A record'),('domain_created','Domain created'),('domain_registrar','Domain registrar')])
            if live: lines.append('Live information (manually observed): ' + live)
        return lines
    if source == 'anyrun':
        data = f if manual else f.get('summary') or {}
        tags = data.get('tags')
        tags = ', '.join(map(str,tags)) if isinstance(tags,list) else tags
        line = '(' + short(tags) + ')' if tags is not None else 'Tags unavailable'
        extra = pairs(data,[('verdict','Verdict'),('threatLevel','TI Threat Level')])
        if extra: line += ' | ' + extra
        return [line]
    if source == 'urlvoid':
        n, d = vendor_ratio(f['detections_counts']) if f.get('detections_counts') else (f.get('detections'), f.get('engines_count'))
        return [f'({n}/{d})' if n is not None and d is not None else 'Detections unavailable']
    if source in ('apivoid', 'ipvoid'):
        return [ratio(f.get('detections'),f.get('engines_count'),'blacklist detections') + (' | ' + pairs(f,[('risk_score','Risk Score'),('category','Category')]) if f.get('risk_score') is not None or f.get('category') is not None else '')]
    if source in ('bluecoat', 'paloalto'):
        fields = [('categories','Categorization'),('last_reviewed','Last Time Rated/Reviewed')] if source == 'bluecoat' else [('categories','Categories'),('risk_level','Risk Level')]
        return [' | '.join((field[1] + '; ' + note_value(f[field[0]])) for field in fields if f.get(field[0]) not in (None, '', [], {})) or 'Findings unavailable']
    if source == 'sucuri':
        results = [', '.join(part.strip() for part in str(f[key]).splitlines() if part.strip()) for key in ('malware','blacklist') if f.get(key)]
        return ['(' + '; '.join(results) + ')' if results else 'Findings unavailable']
    if source in ('centralops','whois'):
        labels = [('canonical_name','Canonical name'),('addresses','Addresses'),('domain_whois','Domain Whois record'),('network_whois','Network Whois record'),('dns_records','DNS records')]
        return [label + ':\n' + '\n'.join('    ' + part for part in str(f[key]).splitlines()) for key,label in labels if f.get(key)] or ['Findings unavailable']
    if source == 'rdap':
        details = dict(f)
        registrar_record = f.get('registrar_record') or {}
        domain_record = f.get('lookup_type') == 'domain' or bool(f.get('registered_domain'))
        domain_label = 'Domain'
        if domain_record:
            if not details.get('registered_domain'):
                details['registered_domain'] = registrar_record.get('registered_domain')
            if not details.get('registered_domain') and f.get('queried_resource'):
                details['registered_domain'] = f['queried_resource']
                domain_label = 'Domain (queried)'
            if not details.get('nameservers'):
                details['nameservers'] = registrar_record.get('nameservers') or 'Not provided'
        if isinstance(f.get('registrar'),list): details['registrar'] = ', '.join(str(item.get('organization') or item.get('name') or item.get('handle') or 'unavailable') for item in f['registrar']) or None
        for key in ('start_address','end_address'):
            if details.get(key): details[key] = defang(details[key], 'ip').replace(':', '[:]')
        extras = []
        if domain_record and registrar_record.get('nameservers') and f.get('nameservers') and registrar_record['nameservers'] != f['nameservers']:
            extras.append('Nameservers (registrar): ' + note_value(registrar_record['nameservers']))
        for record in (f, registrar_record):
            if record.get('redacted'): extras.append('Redactions: Provider explicitly identifies redacted fields (see evidence)')
            names = [entry.get('organization') or entry.get('name') or entry.get('handle') for entry in record.get('registered_entities') or []]
            if any(names): extras.append('Registered organization: ' + ', '.join(dict.fromkeys(filter(None,names))))
            if record.get('registration_country'): extras.append('Registration country: ' + short(record['registration_country']))
            for contact in record.get('abuse_contacts') or []:
                contact = {key: ', '.join(map(str,value)) if isinstance(value,list) else value for key,value in contact.items()}
                value = pairs(contact,[('organization','Organization'),('name','Name'),('abuse_email','Email'),('abuse_phone','Phone'),('contact_url','Contact form')])
                if value: extras.append('Published abuse contact: ' + value)
        return [pairs(details,[('registered_domain',domain_label),('updated_at','Updated'),('nameservers','Nameservers'),('status','Status'),('created_at','Network registered' if f.get('lookup_type') == 'ip' or f.get('start_address') else 'Domain created'),('expires_at','Expires'),('registrar','Domain registrar'),('network_name','Network'),('network','Network'),('start_address','Start IP'),('end_address','End IP')]) or 'Selected registration fields unavailable; see JSON.'] + list(dict.fromkeys(extras))
    if source == 'abuseipdb':
        headline = pairs(f,[('abuseConfidenceScore','Abuse Confidence Score (%)'),('totalReports','Total Reports'),('numDistinctUsers','Reporters'),('activity','Activity'),('risk','Risk'),('isWhitelisted','Whitelisted IP'),('whitelistName','Whitelist name'),('lastReportedAt','Last Reported At')])
        details = pairs(f,[('isp','ISP'),('usageType','Usage Type'),('asn','ASN'),('hostnames','Hostname(s)'),('domain','Domain Name'),('country','Country'),('countryName','Country'),('countryCode','Country code'),('city','City')])
        lines = [headline or 'Findings unavailable']
        if details:
            lines.append('IP Details: ' + ' '.join(details.split()))
        return lines
    if source == 'hybridanalysis' and not manual:
        reports = sorted(f.get('reports') or [], key=lambda item: not bool(item.get('verdict')))
        return [f'{len(reports)} reports returned. ' + ' | '.join(pairs(item,[('verdict','Verdict'),('state','Analysis status'),('error_type','Analysis error'),('threat_score','Threat Score'),('analysis_start_time','Analysis Date')]) for item in reports[:3]) + (' [First 3; full results in JSON.]' if len(reports)>3 else '')]
    return ['; '.join(key.replace('_',' ') + ': ' + note_value(value) for key,value in f.items() if value is not None)]


def provider_note_lines(source, content, url):
    """Provider-specific placement of details and reference links."""
    if source in ('bluecoat', 'paloalto'):
        label = 'Symantec Bluecoat' if source == 'bluecoat' else 'Palo Alto URL Filtering'
        return [label + ': ' + content[0]]
    reference = ' | ' + str(url) if url else ''
    if source in ('centralops','whois'):
        return [('CentralOps:' if source == 'centralops' else 'WHOIS / Domain Lookup:')] + ['  ' + line for line in content] + ([str(url)] if url else [])
    if source == 'rdap':
        return ['Registration (RDAP): ' + ' | '.join(content) + reference]
    if source == 'abuseipdb':
        lines = ['AbuseIPDB: ' + content[0]] + content[1:]
        lines[-1] += reference
        return lines
    if source == 'urlscan':
        body, verdict = [], None
        for line in content:
            match = re.match(r'^\s*(?:urlscan(?:\.io)?\s+Verdict):\s*(.*)$', line, re.I)
            if match and verdict is None: verdict = match.group(1)
            else: body.append(line)
        if verdict is not None:
            return ['URLScan.io Verdict: ' + verdict + reference] + [line for line in body if line.strip()]
        return ['URLScan: ' + str(url or '')] + content
    return None


def triage_notes(report, preferences=None):
    summary = summarize(report)
    kind = report['indicator']['type']
    title = 'URL' if kind == 'url' else 'Domain' if kind == 'domain' else 'IP' if kind in ('ip','ipv4','ipv6') else 'File hash'
    reference = report.get('reviewed_at') or report['collection']['completed_at']
    lines = [title + ' Analysis: ' + defang(report['indicator']['value'],kind)]
    if report['mode'] == 'mock': lines.append('DEMO - SYNTHETIC EVIDENCE (not a live assessment)')
    heading = lines[:]
    blocks = []
    lines = []
    order = ['rdap','anyrun','virustotal','bluecoat','paloalto','sucuri','apivoid','urlvoid','abuseipdb','ipvoid','centralops','whois','hybridanalysis','urlscan']
    labels = dict(LABELS,virustotal='VT',anyrun='ANYRUN',bluecoat='Bluecoat',paloalto='PA URL Filtering',sucuri='SUCURI',urlscan='URLScan')
    api_rows = {row['source']:row for row in summary['sources']}
    for source in order:
        row = api_rows.get(source)
        manual = [(i,m) for i,m in enumerate(report.get('manual_evidence',[]),1) if m['source']==source]
        if source == 'urlscan':
            summaries = [(i,m) for i,m in manual if m.get('review_status','recorded') == 'recorded' and (m.get('fields') or {}).get('summary')]
            if summaries:
                manual = summaries[-1:]
                row = None
        if not row and not manual: continue
        lines.append('')
        if row:
            content = source_lines(source,row['findings'],row.get('queried_at') or reference)
            line = labels[source] + ': ' + content[0]
            if source == 'virustotal' and row['findings']:
                f = row['findings']; stats = f.get('last_analysis_stats')
                total = sum(stats.values()) if isinstance(stats, dict) and all(k in stats for k in ('malicious','suspicious','harmless','undetected')) and all(type(v) is int and v >= 0 for v in stats.values()) else None
                n = f.get('malicious')
                detection = f'({n}/{total})' if type(n) is int and type(total) is int and 0 <= n <= total and total > 0 else '(Vendors Analysis: unavailable)'
                line = 'Virus Total: ' + detection + ' (Last Analysis Date: ' + short(readable_api_date(f.get('last_analysis_at'))) + ')'
                content = [line]
            if source == 'urlscan' and row['findings']:
                line = 'URLScan: ' + short(row.get('report_url'),8192)
                content = [''] + content
            elif row.get('report_url'): line += ' | ' + short(row['report_url'],8192)
            arranged = provider_note_lines(source,source_lines(source,row['findings'],row.get('queried_at') or reference),row.get('report_url'))
            if arranged is not None: lines.extend(arranged)
            else:
                lines.append(line)
                lines.extend('  '+text for text in content[1:])
        for index,item in manual:
            if item.get('review_status') in ('unavailable', 'no_results'):
                status = 'Unable to review' if item['review_status'] == 'unavailable' else 'No matching results'
                if lines and lines[-1]: lines.append('')
                lines.append(labels[source] + ': ' + status + ' | ' + item['report_url'])
                if item.get('additional_data') and item.get('include_additional_in_notes'): lines.append('  ' + item['additional_data'])
                continue
            f = item.get('fields') or {}
            item = dict(item, report_url=f.get('task_url') or item['report_url']) if source == 'anyrun' else item
            content = source_lines(source,f,item['observed_at'],manual=True)
            label = labels[source]
            line = label + ': ' + content[0] + ' | ' + short(item['report_url'],8192)
            if source == 'urlscan' and f.get('summary'):
                line = 'URLScan: ' + short(item['report_url'],8192)
                content = [''] + f['summary'].strip().splitlines()
            if source == 'virustotal' and item.get('template_version') in ('1.2', '1.3') and item.get('review_status', 'recorded') == 'recorded':
                n, d = vendor_ratio(f.get('vendors_analysis'))
                analysis = f'({n}/{d})' if n is not None else ''
                related = ' | '.join(match.group(0) for match in FILE_DETECTIONS.finditer(f.get('vendors_analysis') or ''))
                if related: analysis = (analysis + ' ' + related).strip()
                line = f'Virus Total: {analysis} (Last Analysis Date: {short(f.get("last_analysis_at"))}) | ' + short(item['report_url'],8192)
                content = [line]
            if lines and lines[-1]: lines.append('')
            arranged = provider_note_lines(source,source_lines(source,f,item['observed_at'],manual=True),item['report_url'])
            if arranged is not None: lines.extend(arranged)
            else:
                lines.append(line); lines.extend('  '+text for text in content[1:])
            for custom in item.get('custom_fields', []):
                if custom.get('include_in_notes'):
                    lines.append('  ' + custom['key'] + ': ' + custom['value'])
            if item.get('observation'): lines.append('  Analyst observation: '+short(item['observation'],350))
            if item.get('additional_data') and item.get('include_additional_in_notes') is True:
                lines.append('  Additional analyst data: '+short(item['additional_data'],30000))
            if item.get('transcribed_text'): lines.append('  Transcription: '+short(item['transcribed_text'],250))
        blocks.append((source, lines))
        lines = []
    preferences = preferences or {}
    custom = preferences.get('source_order', [])
    def position(block):
        source, content = block
        size = sum(len(line) + 1 for line in content)
        rank = custom.index(source) if source in custom else len(custom) + order.index(source)
        return (source != 'rdap', rank if preferences.get('note_order') == 'custom' else size)
    lines = heading + [line for _, content in sorted(blocks, key=position) for line in content]
    if not summary['sources'] and not report.get('manual_evidence'): lines.extend(['','No API sources queried; no manual findings recorded.'])
    gaps = [LABELS.get(gap['source'],gap['source']) + ': ' + short(gap['message'],350) for gap in summary['limitations']]
    vt = (report.get('sources',{}).get('virustotal') or {}).get('findings') or {}
    for index,item in enumerate(report.get('manual_evidence',[]),1):
        if item['source']=='virustotal':
            manual_values = dict(item.get('fields') or {})
            if item.get('template_version') in ('1.2', '1.3') and manual_values.get('vendors_analysis'):
                manual_values['malicious'] = vendor_ratio(manual_values['vendors_analysis'])[0]
            differing = [key for key in ('malicious','suspicious','harmless','undetected') if vt.get(key) is not None and manual_values.get(key) is not None and vt[key]!=manual_values[key]]
            if differing: gaps.append(f'VirusTotal API and manual #{index} differ on '+', '.join(differing)+'; compare dates and scope.')
        if item.get('review_status')=='unavailable': gaps.append(f'Manual #{index}: source access/review was unavailable.')
    if gaps: lines.extend(['','Evidence gaps / review:'] + ['- '+gap for gap in gaps])
    return '\n'.join(lines).rstrip() + '\n'
