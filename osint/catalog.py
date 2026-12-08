"""Shared source directory: UI labels and scope, separate from credentials.

Provider IDs are stable keys used by the collectors, manual forms and exports.
Capabilities are derived from the registry rather than duplicated in the UI.
"""
from .providers import REGISTRY

GROUPS = {
    'Reputation & Risk': ('virustotal', 'abuseipdb', 'urlvoid'),
    'URL Filtering': ('paloalto', 'bluecoat'),
    'Website & Sandbox Analysis': ('urlscan', 'sucuri', 'hybridanalysis', 'anyrun'),
    'WHOIS / Domain Lookup': ('rdap', 'centralops', 'whois'),
}
LABELS = dict(rdap='Registration Details (RDAP)', virustotal='VirusTotal', abuseipdb='AbuseIPDB',
              ipvoid='IPVoid', apivoid='API Void', urlvoid='URLVoid', sucuri='Sucuri', urlscan='URLScan',
              bluecoat='Symantec Bluecoat', paloalto='Palo Alto (URL Filtering)', centralops='CentralOps', whois='Other WHOIS Lookup',
              hybridanalysis='Hybrid Analysis', anyrun='ANY.RUN')
DESCRIPTIONS = {
    'rdap': 'Domain and network registration. API access needs no key.',
    'virustotal': 'Reputation, vendor analysis and indicator properties.',
    'abuseipdb': 'IP abuse reports, confidence score and network details.',
    'ipvoid': 'IP blacklist and network information.',
    'apivoid': 'Website reputation API. Requests may consume account credits.',
    'urlvoid': 'Website blacklist results recorded from the provider site.',
    'paloalto': 'URL categories and risk level.',
    'bluecoat': 'Current categorization and last review time.',
    'urlscan': 'Submit a new scan with explicit visibility; retrieve its results.',
    'sucuri': 'Website malware and blacklist findings.',
    'hybridanalysis': 'Look up existing sandbox reports by file hash. No file submission.',
    'anyrun': 'Manual sandbox findings; API uses TI Lookup and requires that entitlement.',
    'centralops': 'Manual DNS and registration findings.',
    'whois': 'Use your preferred WHOIS service and paste its records. Replace the report URL with the page you used.',
}


# Retired adapters remain readable in older exports, but are not selectable.
ACTIVE_SOURCES = {name: REGISTRY[name] for names in GROUPS.values() for name in names}

def directory():
    return [dict(id=name, label=LABELS[name], group=group, kinds=list(REGISTRY[name].kinds),
                 api=REGISTRY[name].lookup is not None, manual=REGISTRY[name].manual,
                 key_required=bool(REGISTRY[name].keys), description=DESCRIPTIONS[name])
            for group, names in GROUPS.items() for name in names]
