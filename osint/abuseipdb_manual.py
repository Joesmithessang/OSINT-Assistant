"""Parse copied AbuseIPDB report text without inferring missing findings."""
import html
import ipaddress
import re

LABELS = dict(abuseConfidenceScore='Abuse Confidence Score (%)', totalReports='Reports',
              numDistinctUsers='Reporters', lastReportedAt='Latest report', activity='Activity',
              risk='Risk', isWhitelisted='Whitelisted IP', whitelistName='Whitelist name',
              ipAddress='IP address', isp='ISP', usageType='Usage Type', asn='ASN',
              hostnames='Hostname(s)', domain='Domain Name', country='Country', city='City',
              report_text='Copied report', parse_warnings='Parsing notices')


def parse_report(raw, indicator=None):
    if not isinstance(raw, str) or len(raw) > 30000:
        raise ValueError('Paste up to 30,000 characters from the AbuseIPDB report')
    text = html.unescape(raw).replace('\u00a0', ' ')
    text = re.sub(r'\[([^\]]+)\]\([^\n]*?\)(?=\s|$)', r'\1', text)
    text = text.replace('**', '').replace('__', '').replace('\r\n', '\n').replace('\r', '\n')
    text = re.sub(r'(?m)^\s*[-•] +', '', text)
    result, warnings = {}, []

    def capture(key, pattern, number=False):
        values = list(dict.fromkeys(re.findall(pattern, text, re.I | re.M)))
        if len(values) > 1:
            warnings.append('Conflicting ' + LABELS[key] + ' values; edit the pasted text to keep one report.')
        elif values:
            value = int(values[0].replace(',', '')) if number else values[0].strip()
            if number and (value > 2**53 - 1 or key == 'abuseConfidenceScore' and value > 100):
                warnings.append('Invalid ' + LABELS[key] + '; value left unset.')
            else:
                result[key] = value

    capture('abuseConfidenceScore', r'Abuse Confidence Score\s*:?\s*(\d+)\s*%', True)
    capture('totalReports', r'(?<![\w,])(\d[\d,]*)\s+reports?\b', True)
    capture('numDistinctUsers', r'(?<![\w,])(\d[\d,]*)\s+reporters?\b', True)
    capture('lastReportedAt', r'\blatest\s+([^\n]+)')
    capture('risk', r'\d+\s*%\s*(Low Risk|Medium Risk|High Risk|Caution|Elevated|Critical)\b')
    capture('activity', r'(Neutral Activity|Suspicious Activity|Malicious Activity|Recent Activity|Activity Trending Down|Activity Trending Up)')
    if re.search(r'Whitelisted IP|\bis on our whitelist\b', text, re.I):
        result['isWhitelisted'] = True
    capture('whitelistName', r'is on our whitelist as\s+([^\n]+)')
    if 'whitelistName' in result:
        result['whitelistName'] = result['whitelistName'].rstrip('.')
    # Only use a report heading or whitelist sentence, not an arbitrary search-box IP.
    candidates = re.findall(r'^\s*([\da-fA-F:.]+)(?:\s+is on our whitelist\b|\s*$)', text, re.M)
    addresses = set()
    for value in candidates:
        try:
            addresses.add(str(ipaddress.ip_address(value)))
        except ValueError:
            pass
    if indicator and any(value != str(ipaddress.ip_address(indicator)) for value in addresses):
        raise ValueError('The pasted report contains a different IP address from this indicator')
    if len(addresses) == 1:
        result['ipAddress'] = addresses.pop()

    labels = {'isp':'isp', 'usage type':'usageType', 'asn':'asn', 'hostname(s)':'hostnames',
              'hostnames':'hostnames', 'domain name':'domain', 'country':'country', 'city':'city'}
    current, blocks = None, {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if re.match(r'ISP, Usage Type, and Location provided by|(?:REPORT|WHOIS)$', line, re.I):
            current = None
            continue
        match = re.match(r'^(ISP|Usage Type|ASN|Hostname\(s\)|Hostnames|Domain Name|Country|City)(?:\s*:\s*|\t+| {2,})(.*)$', line, re.I)
        key = labels.get(line.rstrip(':').lower())
        if key or match:
            current = key or labels[match.group(1).lower()]
            blocks.setdefault(current, []).append([])
            if match and match.group(2).strip():
                blocks[current][-1].append(match.group(2).strip())
        elif re.match(r'^[A-Za-z][A-Za-z ()/-]{1,60}:', line):
            # Unknown labelled sections must not become part of City/ISP/etc.
            label = line.split(':', 1)[0]
            warnings.append('Unmapped field: ' + label + '. Original text retained; add it as an additional field if needed.')
            current = None
        elif current:
            blocks[current][-1].append(line)
    for key, occurrences in blocks.items():
        values = list(dict.fromkeys('\n'.join(lines) for lines in occurrences if lines))
        if len(values) == 1:
            result[key] = values[0]
        elif len(values) > 1:
            warnings.append('Conflicting ' + LABELS[key] + ' values; value left unset.')
    for key in ('abuseConfidenceScore', 'totalReports', 'numDistinctUsers', 'lastReportedAt'):
        if key not in result:
            warnings.append(LABELS[key] + ' not recognized; left unset.')
    return dict(fields=result, warnings=warnings, labels=LABELS)
