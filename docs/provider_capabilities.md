# Provider capabilities

This table describes implemented collection paths, not a provider pricing guarantee. Account permissions and available fields can differ. Use Sources in the app for the same scope, and API keys for credentials.

| Source / ID | Indicators | Methods | Scope |
| --- | --- | --- | --- |
| VirusTotal / `virustotal` | ip, url, domain, hash | API, Manual | Reputation, vendor analysis and indicator properties. |
| AbuseIPDB / `abuseipdb` | ip | API, Manual | IP abuse reports, confidence score and network details. |
| URLVoid / `urlvoid` | url, domain | Manual | Website blacklist results recorded from the provider site. |
| Palo Alto (URL Filtering) / `paloalto` | ip, url, domain | Manual | URL categories and risk level. |
| Symantec Bluecoat / `bluecoat` | url, domain | Manual | Current categorization and last review time. |
| URLScan / `urlscan` | ip, url, domain | API, Manual | Submit a new scan with explicit visibility; retrieve its results. |
| Sucuri / `sucuri` | url, domain | Manual | Website malware and blacklist findings. |
| Hybrid Analysis / `hybridanalysis` | hash | API, Manual | Look up existing sandbox reports by file hash. No file submission. |
| ANY.RUN / `anyrun` | ip, url, domain, hash | API, Manual | Manual sandbox findings; API uses TI Lookup and requires that entitlement. |
| Registration details (RDAP) / `rdap` | ip, url, domain | API, Manual | Domain and network registration. API access needs no key. |
| CentralOps / `centralops` | ip, url, domain | Manual | Manual DNS and registration findings. |

## API limits and field parity

- RDAP does not require a key. Registry and registrar referral records remain separate.
- URLScan API is scan submission/result retrieval only. The website may show live information absent from the result API.
- Hybrid Analysis uses GET `/api/v2/search/hash` on `https://hybrid-analysis.com`. The former POST is retired.
- ANY.RUN uses its TI Lookup API; a sandbox subscription alone does not establish TI API access. Manual sandbox findings remain supported.
- No new file/URL sandbox submission is implemented for Hybrid Analysis or ANY.RUN.

Provider fields are refined against analyst examples. See [terminology](provider_terminology.md) and [adding sources](adding_sources.md).

Other WHOIS Lookup is manual-only for IPs, URLs and domains. Use any preferred WHOIS service, paste the usual registration/DNS records, and set its report URL.
