# Provider terminology

Use website labels for analyst entry and explicit mappings for API values. Similar words do not guarantee equivalent measurements. Keep raw pasted text and API-derived values distinguishable.

| Source | Manual labels / mapping |
| --- | --- |
| VirusTotal | Last Analysis Date; Vendors Analysis. URL Overview properties optional. Domains use Categories; IPs/hashes also offer Basic Properties. Vendor ratios and related detected-file statements are different facts. |
| AbuseIPDB | Abuse Confidence Score (%) → abuseConfidenceScore; Reports → totalReports; Reporters → numDistinctUsers; Latest report → lastReportedAt. ISP/Usage Type/ASN/Hostname(s)/Domain Name/Country/City form IP Details. Activity, Risk and whitelist names require explicit text. |
| URLScan | Summary and provider report URL. Preserve the entire supplied summary, including Live information. API task/page/stats/verdicts are historical scan data; current DNS and scan-count totals are not inferred. |
| Symantec Bluecoat | Current Categorization → categories; Last Time Rated/Reviewed → last_reviewed. Notes shorten the former to Categorization. |
| Palo Alto URL Filtering | Categories → categories; Risk Level → risk_level. Preserve displayed capitalization and hyphenation. |
| RDAP | Distinguish registry/registrar data, domain registration from network registration, and published abuse contacts from generic contacts. |
| Hybrid Analysis | Report verdict, analysis state, environment and errors are separate. A successful API request does not imply a successful sandbox run. |

The source labels in catalog.py drive source selection/directory. Manual field labels are in manual.py. The findings UI uses provider_terms.js and specialized renderers where necessary. Update these together with note rules when refining a source.
