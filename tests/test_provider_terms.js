const assert = require('node:assert/strict');
const terms = require('../web/provider_terms.js');
assert.equal(terms.urlscanVerdict(undefined), 'Unavailable');
assert.equal(terms.urlscanVerdict({}), 'Unavailable');
assert.equal(terms.urlscanVerdict({malicious:true}), 'Malicious');
assert.equal(terms.urlscanVerdict({malicious:false,hasVerdicts:false}), 'No classification');
assert.equal(terms.urlscanVerdict({malicious:false}), 'Unavailable');
assert.equal(terms.urlscanVerdict({malicious:false,categories:[]}), 'No classification');
assert.equal(terms.urlscanVerdict({malicious:'false'}), 'Unavailable');
assert.equal(terms.fields.abuseipdb.abuseConfidenceScore, 'Confidence of Abuse');
console.log('8 provider terminology checks passed');

assert.equal(terms.fields.abuseipdb.numDistinctUsers, 'Reporters');
