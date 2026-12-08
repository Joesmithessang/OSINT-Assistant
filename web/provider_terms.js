/* Provider terminology is a display layer; stored API evidence is unchanged. */
const ProviderTerms = {
  urlscanVerdict(verdict) {
    if (!verdict || typeof verdict !== 'object') return 'Unavailable';
    if (verdict.malicious === true) return 'Malicious';
    if (verdict.hasVerdicts === false) return 'No classification';
    // A false malicious flag alone is not a positive benign verdict.
    if (verdict.malicious === false && Array.isArray(verdict.categories) && !verdict.categories.length) return 'No classification';
    return 'Unavailable';
  },
  fields: {
    abuseipdb: {abuseConfidenceScore:'Confidence of Abuse',totalReports:'Total Reports',numDistinctUsers:'Reporters',lastReportedAt:'Last Reported',isp:'ISP',usageType:'Usage Type',countryCode:'Country',isTor:'Tor Exit Node',ipAddress:'IP Address',domain:'Domain Name',hostnames:'Hostname(s)',isWhitelisted:'Whitelisted IP',countryName:'Country'},
    apivoid: {detections:'Detections',engines_count:'Engines Count',detection_rate:'Detection Rate',risk_score:'Risk Score',category:'Category',engines:'Blacklist Engines',domain_parts:'Domain Information',server_details:'Server Details',security_checks:'Security Checks'},
    anyrun: {summary:'TI Lookup Summary',sourceTasks:'Source Tasks',relatedDNS:'Related DNS',relatedURLs:'Related URLs',destinationIP:'Destination IP',relatedFiles:'Related Files',destinationPort:'Destination Port'}
  }
};
if (typeof module !== 'undefined' && module.exports) module.exports = ProviderTerms;
