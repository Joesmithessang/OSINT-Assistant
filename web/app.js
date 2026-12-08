const $ = id => document.getElementById(id);
const token = document.querySelector('meta[name="session-token"]').content;
let detection = null;
let version = 0;
let timer;
let busy = false;
let currentCase = null;
let currentReport = null;
let selectedAttachment = null;
let selectedArtifact = null;
let attachmentMethod = 'file';
let previewUrl = null;
let imageVersion = 0;
let imageLoading = false;
let savedImageUrls = [];
let sourceSettings = [];
let sourceChoices = {};
let manualDirty = false;
let previousManualSource = '';
let fieldOverrides = {};
let customFieldRows = [];
let editFieldsEnabled = false;
let editingManualIndex = null;
let noteState = null;
let noteDirty = false;
let noteSaving = false;


function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}
async function api(path, body) {
  if ((noteDirty || noteSaving) && ['/api/open','/api/collect','/api/manual','/api/remove-finding','/api/urlscan-result','/api/collect-source'].includes(path)) throw new Error('Save or cancel your case note edits first.');
  const response = await fetch(path, {method:'POST', headers:{'Content-Type':'application/json','X-Session-Token':token}, body:JSON.stringify(body)});
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || 'Request failed');
  return data;
}
function message(text) {
  $('message').textContent = text;
  $('message').hidden = !text;
}
function selection(manual = false) {
  return [...$('sources').querySelectorAll('select')].filter(input => manual ? ['manual','both'].includes(input.value) : ['api','both'].includes(input.value)).map(input => input.dataset.source);
}
function urlscanOptions() {
  return {action:'scan', visibility:$('urlscanVisibility').value || null};
}
function scanTarget(indicator) {
  if (['ip','ipv4','ipv6'].includes(indicator.type)) return 'http://' + (indicator.value.includes(':') ? '[' + indicator.value + ']' : indicator.value) + '/';
  return indicator.type === 'domain' ? 'https://' + indicator.value + '/' : indicator.value;
}
function urlscanLinks(settings, indicator) {
  return settings.map(source => source.id !== 'urlscan' ? source : {...source, actionLabel:'Open scan form',link:{direct:true,url:'https://urlscan.io/#' + encodeURIComponent(scanTarget(indicator))}});
}
$('urlscanVisibility').addEventListener('change',() => { $('tabsHint').replaceChildren(); updateButton(); });
function updateButton() {
  const reserved = detection && !detection.public && selection().length;
  $('collectButton').disabled = busy || !detection || reserved || !($('eventRef').value.trim()) || selection().length + selection(true).length === 0;
  $('openManualTabs').disabled = busy || !detection || selection(true).length === 0;
  const scanSelected = selection().includes('urlscan') || selection(true).includes('urlscan');
  const opts = urlscanOptions();
  $('urlscanOptions').hidden = !scanSelected || !detection;
  $('urlscanVisibilityLabel').hidden = opts.action !== 'scan' || !selection().includes('urlscan');
  $('urlscanVisibility').disabled = busy;
  if (scanSelected && selection().includes('urlscan') && opts.action === 'scan' && !opts.visibility) $('collectButton').disabled = true;
  $('urlscanTarget').textContent = detection ? 'Scan address: ' + scanTarget(detection) : '';
  $('urlscanHint').textContent = (detection && ['ip','ipv4','ipv6'].includes(detection.type) ? 'IP scans visit the HTTP website on this address. Enter a full URL to use HTTPS or a specific path. ' : '') + (selection().includes('urlscan') ? 'A new scan is submitted with your chosen visibility. Public is visible to everyone; unlisted is not private.' : 'Open the scan form, choose visibility and submit on URLScan.');
}
$('eventRef').addEventListener('input',() => { $('tabsHint').replaceChildren(); updateButton(); });
function drawSources() {
  $('sources').replaceChildren();
  if (!detection) return;
  const live = true;
  const groups = [...new Set(detection.sources.map(source => source.group))].map(group => [group, detection.sources.filter(source => source.group === group).map(source => source.id)]);
  for (const [title, ids] of groups) {
    const available = ids.map(id => detection.sources.find(source => source.id === id)).filter(source => source && source.applicable);
    if (!available.length) continue;
    const group = element('section',undefined,'source-group');
    group.setAttribute('aria-label',title);
    group.append(element('h3',title,'source-group-title'));
    const grid = element('div',undefined,'source-group-grid');
    group.append(grid); $('sources').append(group);
    for (const source of available) {
    const label = element('label', undefined, 'source');
    label.append(element('span',source.label));
    const input = element('select'); input.dataset.source = source.id;
    const ready = source.api && (!live || source.configured);
    for (const [value,text] of [['off','Not selected'],['api','API'],['manual','Manual'],['both','API + Manual']]) {
      if (!source.api && ['api','both'].includes(value)) continue;
      if (source.manual === false && ['manual','both'].includes(value)) continue;
      const option = element('option',text); option.value = value; option.disabled = ['api','both'].includes(value) && !ready;
      input.append(option);
    }
    const chosen = sourceChoices[source.id] || (ready && source.id === 'rdap' ? 'api' : 'off');
    input.value = !ready && ['api','both'].includes(chosen) ? (source.manual === false ? 'off' : 'manual') : chosen;
    if (!input.value) input.value = 'off';
    input.addEventListener('change',() => {sourceChoices[source.id] = input.value; $('tabsHint').replaceChildren(); updateButton();});
    label.append(input);
    if (live && source.api && !source.configured) label.append(element('small',source.manual === false ? 'API key needed' : 'API key needed · manual ready'));
    grid.append(label);
    }
  }
  updateButton();
}
async function detect() {
  const requestVersion = ++version;
  const input = $('indicator').value.trim();
  detection = null;
  updateButton();
  if (!input) {
    $('detection').textContent = 'Enter an indicator to detect its type.';
    $('sources').replaceChildren(element('p','Enter an indicator to see relevant sources.'));
    return;
  }
  try {
    const data = await api('/api/identify', {indicator:input});
    if (requestVersion !== version) return;
    detection = data;
    $('detection').textContent = data.type.toUpperCase() + ' detected · ' + data.value + (data.public ? '' : ' · Reserved or non-public; manual entry or demo available');
    drawSources();
  } catch (error) {
    if (requestVersion !== version) return;
    $('detection').textContent = error.message;
    $('sources').replaceChildren();
  }
}
$('indicator').addEventListener('input', () => {
  sourceChoices.urlscan = 'off';
  $('tabsHint').replaceChildren(); $('queueTabsHint').replaceChildren();
  ++version;
  detection = null;
  updateButton();
  clearTimeout(timer);
  timer = setTimeout(detect, 250);
});
let keySaving = false;
function drawKeySettings(data) {
  $('settingsRows').replaceChildren();
  $('keyStorageHint').textContent = data.storage_supported
    ? 'Keys are saved in Windows Credential Manager and apply immediately.'
    : 'UI key storage is available on Windows. On this system, set provider environment variables before starting the server.';
  for (const source of data.sources) {
    const form = element('form',undefined,'key-setting');
    const heading = element('div',undefined,'key-heading');
    heading.append(element('strong',source.label),element('span',source.error ? 'Storage unavailable' : source.origin === 'saved' ? 'Saved key' : source.origin === 'environment' ? 'Environment key' : 'Key needed','hint'));
    const edit = element('button',source.configured ? 'Manage' : 'Add key','secondary key-action'); edit.type = 'button'; edit.disabled = !data.storage_supported;
    edit.setAttribute('aria-label',(source.configured ? 'Manage ' : 'Add ') + source.label + ' key');
    const editor = element('div',undefined,'key-editor'); editor.hidden = true; editor.id = 'key-editor-' + source.id;
    edit.setAttribute('aria-controls',editor.id); edit.setAttribute('aria-expanded','false'); heading.append(edit);
    const label = element('label',source.saved ? 'Replace API key' : 'API key');
    const input = element('input'); input.type = 'password'; input.autocomplete = 'new-password'; input.spellcheck = false; input.maxLength = 2048;
    input.setAttribute('aria-label',source.label + ' API key'); input.disabled = !data.storage_supported;
    label.append(input);
    const actions = element('div',undefined,'key-actions');
    const save = element('button','Save','secondary key-action'); save.type = 'submit'; save.disabled = !data.storage_supported;
    const remove = element('button','Remove saved key','secondary key-action'); remove.type = 'button'; remove.hidden = !source.saved; remove.disabled = !data.storage_supported;
    const cancel = element('button','Cancel','secondary key-action'); cancel.type = 'button';
    function closeEditor() {input.value = ''; editor.hidden = true; edit.setAttribute('aria-expanded','false'); edit.focus();}
    edit.addEventListener('click',() => {if (keySaving) return; if (!editor.hidden) {closeEditor(); return;} editor.hidden = false; edit.setAttribute('aria-expanded','true'); input.focus();});
    cancel.addEventListener('click',closeEditor);
    actions.append(save,cancel,remove); editor.append(label,actions); form.append(heading,editor);
    if (source.error) form.append(element('p',source.error,'hint'));
    if (source.saved && source.environment) editor.append(element('p','Removing the saved key will use the existing environment key.','hint'));
    async function change(action) {
      if (keySaving) return;
      if (action === 'save' && !input.value.trim()) {input.focus(); $('keyStatus').textContent = 'Enter a key first.'; return;}
      if (action === 'remove' && !confirm('Remove the saved ' + source.label + ' key from this Windows user? This does not revoke it with the provider.')) return;
      keySaving = true; $('closeSettings').disabled = true;
      $('settingsRows').querySelectorAll('button,input').forEach(control => control.disabled = true);
      $('keyStatus').textContent = 'Updating key…';
      try {
        const result = await api('/api/keys/' + action,{source:source.id,...(action === 'save' ? {key:input.value} : {})});
        input.value = ''; drawKeySettings(result);
        $('keyStatus').textContent = action === 'save' ? source.label + ' key saved. Provider access is checked during your next lookup.' : source.label + ' saved key removed.';
        if ($('indicator').value.trim()) await detect();
        if (currentReport) {sourceSettings = (await api('/api/identify',{indicator:currentReport.indicator.value})).sources; updateFindingMethod();}
      } catch (error) {
        $('keyStatus').textContent = error.message;
        $('settingsRows').querySelectorAll('button,input').forEach(control => control.disabled = !data.storage_supported);
      } finally {keySaving = false; $('closeSettings').disabled = false;}
    }
    form.addEventListener('submit',event => {event.preventDefault(); change('save');});
    remove.addEventListener('click',() => change('remove'));
    $('settingsRows').append(form);
  }
}
$('settingsButton').addEventListener('click', async () => {
  $('settings').showModal(); $('keyStatus').textContent = 'Loading API keys…';
  try {drawKeySettings(await api('/api/keys',{})); $('keyStatus').textContent = '';}
  catch (error) {$('keyStatus').textContent = error.message;}
});
$('settings').addEventListener('cancel',event => {if (keySaving) event.preventDefault();});
$('settings').addEventListener('close',() => {$('settingsRows').replaceChildren(); $('keyStatus').textContent = '';});
$('closeSettings').addEventListener('click', () => {if (!keySaving) $('settings').close();});
function addLink(parent, url, label) {
  try {
    const parsed = new URL(url);
    if (!['https:','http:'].includes(parsed.protocol) || parsed.username || parsed.password) return;
    const link = element('a', label, 'report-link');
    link.href = parsed.href;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    parent.append(link);
  } catch {}
}
function facts(parent, values) {
  const list = element('dl', undefined, 'facts');
  for (const [label,value] of values) {
    const group = element('div');
    const display = value === null || value === undefined ? 'Unavailable' : Array.isArray(value) && value.every(item => typeof item !== 'object') ? (value.join('\n') || 'None returned') : typeof value === 'object' ? JSON.stringify(value) : String(value);
    const readableLabel = label.replaceAll('_',' ').replace(/([a-z])([A-Z])/g,'$1 $2');
    group.append(element('dt',readableLabel.charAt(0).toUpperCase() + readableLabel.slice(1)),element('dd',display));
    list.append(group);
  }
  parent.append(list);
}
function utcDate(value) {
  if (typeof value !== 'number') return null;
  const date = new Date(value * 1000);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}
function dataTable(parent, headings, rows) {
  const wrap = element('div',undefined,'data-table-wrap');
  const table = element('table',undefined,'data-table');
  const head = element('thead'); const header = element('tr');
  for (const label of headings) { const cell = element('th',label); cell.scope = 'col'; header.append(cell); }
  head.append(header); table.append(head); const body = element('tbody');
  for (const values of rows) {
    const row = element('tr');
    for (const value of values) row.append(element('td', value === null || value === undefined ? 'Unavailable' : String(value)));
    body.append(row);
  }
  table.append(body); wrap.append(table); parent.append(wrap);
}
function abuseManualRows(fields, labels = {}) {
  const detailKeys = ['isp','usageType','asn','hostnames','domain','country','city'];
  const detailLabels = {isp:'ISP',usageType:'Usage Type',asn:'ASN',hostnames:'Hostname(s)',domain:'Domain Name',country:'Country',city:'City'};
  const rows = Object.entries(fields).filter(([key,value]) => value !== null && !detailKeys.includes(key) && !['report_text','ip_details','parse_warnings'].includes(key)).map(([key,value]) => [key === 'numDistinctUsers' ? 'Reporters' : labels[key] || key,value]);
  const details = detailKeys.filter(key => fields[key] !== undefined && fields[key] !== null && fields[key] !== '').map(key => detailLabels[key] + ': ' + String(fields[key]).replace(/\s+/g,' ').trim()).join('; ');
  if (details || fields.ip_details) rows.push(['IP Details', details || String(fields.ip_details).replace(/\s+/g,' ').trim()]);
  return rows;
}
function observationDate(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : new Intl.DateTimeFormat('en-GB',{day:'2-digit',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit',timeZone:'UTC'}).format(date) + ' UTC';
}
function renderAbuseFindings(parent, fields, labels = {}) {
  const metrics = element('dl',undefined,'abuse-metrics');
  for (const [key,title] of [['abuseConfidenceScore','Abuse Confidence Score'],['totalReports','Reports'],['numDistinctUsers','Reporters'],['lastReportedAt','Latest report']]) {
    const cell = element('div'); const value = fields[key];
    const displayed = value === undefined || value === null ? 'Not recorded' : key === 'abuseConfidenceScore' ? value + '%' : typeof value === 'number' ? value.toLocaleString('en-US') : value;
    cell.append(element('dt',title),element('dd',displayed)); metrics.append(cell);
  }
  parent.append(metrics);
  const context = element('div',undefined,'abuse-context');
  for (const key of ['activity','risk','whitelistName']) if (fields[key]) context.append(element('span',fields[key],'abuse-tag'));
  if (fields.isWhitelisted === true) context.append(element('span','Whitelisted IP','abuse-tag'));
  if (context.childNodes.length) parent.append(context);
  const detail = abuseManualRows(fields,labels).find(([label]) => label === 'IP Details');
  if (detail) {
    const block = element('section',undefined,'abuse-ip-details');
    block.append(element('h4',detail[0]),element('p',detail[1])); parent.append(block);
  }
}
function render(data) {
  const report = data.report;
  noteState = null; noteDirty = false; setNoteEditing(false);
  $('editNotes').disabled = true;
  for (const id of ['navCase','navFindings','navNotes']) $(id).disabled = false;
  $('navCase').textContent = 'Case: ' + (report.event_ref || 'Unassigned');
  const sameIndicator = currentReport?.indicator.value === report.indicator.value && currentReport?.event_ref === report.event_ref;
  const preferredSource = sameIndicator ? $('manualSource').value : null;
  manualDirty = false;
  for (const url of savedImageUrls) URL.revokeObjectURL(url);
  savedImageUrls = [];
  clearAttachment();
  $('manualForm').reset();
  currentCase = report.case_id;
  currentReport = report;
  if ($('indicator').value !== report.indicator.value) { $('indicator').value = report.indicator.value; detect(); }
  refreshCaseWorkspace(report);
  $('triagePreview').value = report.event_ref ? 'Loading case note…' : data.triage_notes || '';
  $('copyNotes').disabled = !!report.event_ref;
  $('caseNotesDownload').disabled = !!report.event_ref;
  $('tabsHint').replaceChildren(); $('queueTabsHint').replaceChildren();
  $('notesStatus').textContent = '';
  $('manualStatus').textContent = '';
  $('manualSource').replaceChildren();
  const manualSources = data.source_settings || detection?.sources || Object.keys(report.sources).map(id => ({id, label:id, applicable:true}));
  for (const source of manualSources.filter(source => source.applicable && (source.api || source.manual !== false))) {
    const option = element('option',source.manual_label || source.label); option.value = source.id; $('manualSource').append(option);
  }
  sourceSettings = urlscanLinks(manualSources, report.indicator, report.collection_plan?.urlscan_options);
  const pendingSource = data.summary?.pending_manual_sources?.[0];
  const lastSource = report.manual_evidence?.at(-1)?.source;
  if (preferredSource || pendingSource || lastSource) $('manualSource').value = preferredSource || pendingSource || lastSource;
  previousManualSource = $('manualSource').value;
  drawManualFields();
  $('manualTime').value = new Date().toISOString();
  $('manualItems').replaceChildren();
  for (const [manualIndex,item] of (report.manual_evidence || []).entries()) {
    const entry = element('details',undefined,'panel provider-card recorded-observation');
    const heading = element('summary',undefined,'provider-head');
    const provider = manualSources.find(s => s.id === item.source);
    heading.append(element('h2',provider?.manual_label || provider?.label || item.source),element('span','Collection: Manual','status'));
    entry.append(heading,element('p','Observed: ' + observationDate(item.observed_at),'hint'));
    if (item.observation) entry.append(element('p',item.observation));
    if (item.screenshot) entry.append(element('p','Attached/imported: ' + (item.attachment?.attached_at || item.imported_at || 'Unavailable') + ' · Method: ' + (item.attachment?.acquisition || 'manual') + ' · Image capture time: ' + (item.attachment?.captured_at || 'Unknown'),'muted'));
    if (item.fields) {
      if (item.source === 'abuseipdb') renderAbuseFindings(entry,item.fields,item.field_labels);
      else facts(entry,Object.entries(item.fields).filter(([,value]) => value !== null).map(([key,value]) => [item.field_labels?.[key] || key,value]));
      if (item.source === 'abuseipdb' && item.fields.report_text) {
        const original = element('details'); original.append(element('summary','Original Pasted Report'),element('pre',item.fields.report_text)); entry.append(original);
      }
      if (item.source === 'abuseipdb') for (const warning of item.fields.parse_warnings || []) entry.append(element('p',warning,'hint'));
    }
    const footer = element('div',undefined,'observation-footer');
    footer.append(element('span',({recorded:'Findings recorded',no_results:'No matching results',unavailable:'Unable to review'}[item.review_status || 'recorded']) || item.review_status,'observation-status'));
    addLink(footer,item.report_url,'Open report ↗'); entry.append(footer);
    for (const artifact of item.artifacts || []) { const download = element('button','Download ' + artifact.original_name,'secondary'); download.type = 'button'; download.addEventListener('click',() => downloadArtifact(artifact.file,artifact.original_name)); entry.append(download); }
    if (item.custom_fields?.length) {
      const custom = element('details'); custom.append(element('summary','Additional Fields'));
      facts(custom,item.custom_fields.map(field => [field.key + (field.include_in_notes ? ' · in notes' : ''),field.value])); entry.append(custom);
    }
    if (Object.keys(item.field_overrides || {}).length) entry.append(element('p','Includes analyst-edited fields. Original pasted data is retained.','hint'));
    if (item.additional_data) { const extra = element('details'); extra.append(element('summary','Additional Data · ' + (item.include_additional_in_notes === true ? 'included in notes' : 'evidence only')),element('pre',item.additional_data)); entry.append(extra); }
    if (item.transcribed_text) { const text = element('details'); text.append(element('summary','Previously Recorded Text'),element('pre',item.transcribed_text)); entry.append(text); }
    if (item.screenshot) {
      const button = element('button','View attached screenshot','secondary'); button.type = 'button';
      button.addEventListener('click', async () => {
        button.disabled = true; const caseId = report.case_id;
        try {
          const response = await fetch('/api/screenshot',{method:'POST',headers:{'Content-Type':'application/json','X-Session-Token':token},body:JSON.stringify({case_id:caseId,name:item.screenshot})});
          if (!response.ok) throw new Error('Unable to verify or load screenshot');
          const blob = await response.blob(); if (currentCase !== caseId) return;
          const url = URL.createObjectURL(blob); savedImageUrls.push(url);
          const img = element('img',undefined,'attached-image'); img.alt = item.source + ' evidence screenshot'; img.src = url;
          entry.append(img); button.hidden = true;
        } catch (error) { $('manualStatus').textContent = error.message; button.disabled = false; }
      }); entry.append(button);
    }
    const actions = element('div',undefined,'actions');
    const edit = element('button','Edit findings','secondary'); edit.type = 'button';
    edit.addEventListener('click',() => editManualFinding(manualIndex));
    const remove = element('button','Remove entry','secondary'); remove.type = 'button';
    remove.addEventListener('click',() => removeFinding(item.source,manualIndex));
    actions.append(edit,remove); entry.append(actions);
    $('manualItems').append(entry);
  }
  $('results').hidden = false;
  $('activeCase').hidden = false; $('activeCaseLabel').textContent = report.event_ref || 'Unassigned'; $('activeIndicator').textContent = report.indicator.value;
  if (location.hash && location.hash !== '#workspace') history.replaceState(null,'','#workspace');
  showPage('workspace');
  $('lookupPanel').open = false;
  $('savedManualPanel').hidden = !(report.manual_evidence || []).length;
  if (!sameIndicator) {showResultsView('findings'); $('manualPanel').open = !!pendingSource;}
  $('qualityHeading').textContent = data.summary?.limitations?.length ? 'Evidence Gaps (' + data.summary.limitations.length + ')' : 'Evidence Coverage';
  $('resultMode').textContent = report.mode === 'mock' ? 'SYNTHETIC TEST RECORD' : 'LIVE EVIDENCE';
  $('resultTitle').textContent = report.indicator.value;
  $('eventTitle').textContent = 'Case / event: ' + (report.event_ref || 'Unassigned legacy collection');
  if (report.event_ref) $('eventRef').value = report.event_ref;
  drawManualQueue(report);
  $('eventBundle').hidden = !report.event_ref;

  const activeApi = Object.values(report.sources).filter(row => row.status !== 'disabled');
  $('coverage').textContent = (report.mode === 'mock' ? 'Synthetic · ' : '') + activeApi.length + (activeApi.length === 1 ? ' API source entry · ' : ' API source entries · ') + (report.manual_evidence || []).length + ((report.manual_evidence || []).length === 1 ? ' manual entry' : ' manual entries');
  $('savedPath').textContent = 'Saved to ' + data.folder;
  $('qualityList').replaceChildren();
  for (const item of data.summary?.limitations || []) $('qualityList').append(element('li', (sourceSettings.find(source => source.id === item.source)?.label || item.source) + ': ' + item.message));
  if (!$('qualityList').children.length) $('qualityList').append(element('li', 'No automated limitations flagged. Review source dates and findings before drawing conclusions.'));
  $('providerResults').replaceChildren();
  for (const [name,row] of Object.entries(report.sources)) {
    if (row.status === 'disabled') continue;
    const card = element('details', undefined, 'panel provider-card');
    const head = element('summary', undefined, 'provider-head');
    const label = manualSources.find(source => source.id === name)?.label || name;
    const statusLabels = {success:'API Retrieved',mock:'Test fixture',no_results:'No matching records',partial:'Partially retrieved',not_configured:'Key needed'};
    head.append(element('h2',label),element('span','Collection: ' + (statusLabels[row.status] || row.status.replaceAll('_',' ')),'status' + (['success','mock'].includes(row.status) ? '' : ' issue')));
    card.append(head);
    if (row.error) card.append(element('p',row.error));
    if (name === 'virustotal' && row.findings) {
      const f = row.findings;
      const stats = f.last_analysis_stats;
      const complete = stats && ['malicious','suspicious','harmless','undetected'].every(key => Number.isInteger(stats[key])) && Object.values(stats).every(n => Number.isInteger(n) && n >= 0);
      const total = complete ? Object.values(stats).reduce((a,b) => a+b,0) : null;
      facts(card,[['Vendors Analysis',Number.isInteger(f.malicious) && total > 0 && f.malicious <= total ? f.malicious + '/' + total : null],['Last Analysis Date',f.last_analysis_at]]);
      card.append(element('p','API ratio uses all returned analysis categories; Last Analysis Date is UTC.','hint'));
      const overview = element('details'); overview.append(element('summary',report.indicator.type === 'url' ? 'URL Overview' : 'Additional Details'));
      const categories = f.categories && Object.entries(f.categories).map(([provider,value]) => value + ' (' + provider + ')').join('\n');
      if (report.indicator.type === 'url') {
        let domain = null; try {domain = new URL(f.url || report.indicator.value).hostname;} catch {}
        facts(overview,[['Final URL',f.last_final_url],['Domain',domain],['Serving IP',f.serving_ip],['Current Status Code',f.last_http_response_code],['Category',categories],['Tags',f.tags]]);
      } else {
        facts(overview,[['Categories',categories]]);
        if (['ip','ipv4','ipv6','hash','md5','sha1','sha256'].includes(report.indicator.type)) {
          overview.append(element('h3','Basic Properties'));
          const keys = ['ip','ipv4','ipv6'].includes(report.indicator.type) ? ['asn','as_owner','country','network'] : ['md5','sha1','sha256','meaningful_name','type_description','size'];
          facts(overview,keys.map(key => [key,f[key]]));
        }
      }
      card.append(overview);
      const enginePanel = element('details');
      enginePanel.append(element('summary',"Security Vendors' Analysis" + (Array.isArray(f.engine_results) ? ' (' + f.engine_results.length + ')' : '')));
      if (Array.isArray(f.engine_results) && f.engine_results.length) {
        const order = {malicious:0,suspicious:1,harmless:2,undetected:3};
        dataTable(enginePanel,['Security vendor','Category','Detection result'],[...f.engine_results].sort((a,b) => (order[a.category] ?? 4) - (order[b.category] ?? 4)).map(item => [item.engine,item.category,item.result]));
      } else enginePanel.append(element('p','Individual vendor results were not retained in this saved case or were not supplied. A fresh collection with the updated connector will retain them when available.'));
      card.append(enginePanel);
      if (f.flagged_engines?.length) {
        card.append(element('h3','Flagged By'));
        dataTable(card,['Security vendor','Category','Detection result'],f.flagged_engines.map(item => [item.engine,item.category,item.result]));
      }
      const community = element('details'); community.append(element('summary','Community'));
      facts(community,[['Community Score',f.reputation],['Harmless votes',f.total_votes?.harmless],['Malicious votes',f.total_votes?.malicious]]);
      community.append(element('p','Assistant note: Community Score reflects weighted community votes, independently of security vendor detections.','muted')); card.append(community);
      const technical = element('details'); technical.append(element('summary','Details'));
      if (f.categories && Object.keys(f.categories).length) facts(technical,[['Categories',Object.entries(f.categories).map(([vendor,value]) => vendor + ': ' + value).join('\n')]]);
      const vtLabels = {registrar:'Registrar',creation_date:'Creation Date',last_update_date:'Last Update Date',asn:'ASN',as_owner:'AS Owner',country:'Country',network:'Network',meaningful_name:'Name',type_description:'File Type',size:'Size',last_final_url:'Last Final URL',last_http_response_code:'Last HTTP Response Code'};
      const extra = ['registrar','creation_date','last_update_date','asn','as_owner','country','network','meaningful_name','type_description','size','last_final_url','last_http_response_code'];
      facts(technical, extra.filter(key => f[key] !== null && f[key] !== undefined).map(key => [vtLabels[key], key.endsWith('_date') ? utcDate(f[key]) : f[key]]));
      if (Array.isArray(f.last_dns_records) && f.last_dns_records.length) {
        technical.append(element('h3','Last DNS Records'));
        const dns = f.last_dns_records;
        const values = type => dns.filter(record => type.includes(record.type)).map(record => record.value).join('\n') || null;
        facts(technical,[['IP addresses',values(['A','AAAA'])],['Mail servers',values(['MX'])],['Name servers',values(['NS'])],['DNS observed (UTC)',utcDate(f.last_dns_records_date)]]);
        const records = element('details'); records.append(element('summary','All DNS Records (' + dns.length + ')'));
        dataTable(records,['Type','Value','TTL (seconds)'],dns.map(record => [record.type,record.value,record.ttl])); technical.append(records);
      }
      if (f.last_https_certificate) {
        const cert = f.last_https_certificate;
        technical.append(element('h3','Last HTTPS Certificate'));
        facts(technical,[['Subject organization',cert.subject?.O],['Subject common name',cert.subject?.CN],
          ['Issuer',cert.issuer?.CN || cert.issuer?.O],['Valid from (UTC)',cert.validity?.not_before],
          ['Valid until (UTC)',cert.validity?.not_after],['Certificate observed (UTC)',utcDate(f.last_https_certificate_date)]]);
        const names = cert.extensions?.subject_alternative_name;
        if (Array.isArray(names)) {
          const host = report.indicator.type === 'domain' ? report.indicator.value.toLowerCase() : null;
          if (host) {
            const matching = names.filter(name => typeof name === 'string' && (name.toLowerCase() === host || (name.startsWith('*.') && host.endsWith(name.slice(1).toLowerCase()) && host.split('.').length === name.split('.').length)));
            technical.append(element('p',matching.length ? 'Queried hostname appears in certificate names: ' + matching.join(', ') : 'Queried hostname was not found in the returned certificate alternative names.', 'muted'));
          }
          const namesPanel = element('details'); namesPanel.append(element('summary','Certificate Names (' + names.length + ')'),element('p',names.join(', '))); technical.append(namesPanel);
        }
        technical.append(element('p','Assistant note: This is a historical certificate observation, not a live TLS validation.','muted'));
      }
      card.append(technical);
      if (report.mode === 'live') addLink(card,row.report_url,'Open VirusTotal report ↗');
    } else if (name === 'rdap' && row.findings) {
      const renderRegistration = (parent, f, title) => {
        parent.append(element('h3',title));
        const names = entries => entries?.map(entry => entry.organization || entry.name || entry.handle).filter(Boolean).join(', ') || null;
        const ids = f.registrar?.flatMap(entry => entry.public_ids || []).map(id => id.identifier).join(', ') || null;
        facts(parent,[['Resource',f.registered_domain || f.queried_resource],['Handle',f.handle],
          ['Registrar',names(f.registrar)],['Registrar ID',ids],['Registered organization',names(f.registered_entities)],
          [f.lookup_type === 'ip' ? 'Network registered' : 'Created',f.created_at],['Updated',f.updated_at],
          ['Expires',f.expires_at],['Domain age (days)',f.domain_age_days],['Status',f.status],['Nameservers',f.nameservers],
          ['DNSSEC',f.dnssec?.delegationSigned === true ? 'Signed' : f.dnssec?.delegationSigned === false ? 'Unsigned' : null]
        ].filter(([label]) => f.lookup_type !== 'ip' || !['Registrar','Registrar ID','Expires','Domain age (days)','Nameservers','DNSSEC'].includes(label)));
        if (f.lookup_type === 'ip') facts(parent,[['Network name',f.network_name],['Range',f.start_address + ' – ' + f.end_address],
          ['CIDR blocks',f.cidr_blocks],['Network type',f.network_type],['Registration country',f.registration_country],['Parent handle',f.parent_handle]]);
        if (f.abuse_contacts?.length) {
          parent.append(element('h4','Published Abuse Contacts'));
          for (const contact of f.abuse_contacts) facts(parent,[['Organization',contact.organization || contact.name || contact.handle],
            ['Email',contact.abuse_email],['Phone',contact.abuse_phone],['Contact form',contact.contact_url]]);
        }
        if (f.notices?.length || f.remarks?.length || f.redacted?.length) {
          const details = element('details'); details.append(element('summary','Registry Notices & Redactions'));
          for (const item of [...(f.notices || []),...(f.remarks || [])]) {
            if (item.title) details.append(element('strong',item.title));
            if (item.description) details.append(element('p',Array.isArray(item.description) ? item.description.join(' ') : String(item.description)));
          }
          if (f.redacted?.length) details.append(element('p','The provider identifies redacted fields. Details are retained in the JSON evidence.'));
          parent.append(details);
        }
        if (report.mode === 'live' && f.record_url) addLink(parent,f.record_url,'Open registration record ↗');
      };
      renderRegistration(card,row.findings,'Registry record');
      if (row.findings.registrar_record) {
        const registrar = element('details'); registrar.append(element('summary','Registrar Record'));
        renderRegistration(registrar,row.findings.registrar_record,'Registrar details'); card.append(registrar);
      } else if (row.findings.registrar_lookup) card.append(element('p',row.findings.registrar_lookup.message || 'Registrar Record unavailable.','hint'));
    } else if (row.findings?.recent_scans) {
      if (row.findings.action === 'scan') {
        facts(card,[['Action','New scan'],['Visibility',row.findings.submission?.visibility]]);
        if (row.findings.result_status !== 'complete') {
          card.append(element('p','Scan submitted. Result not yet retrieved.'));
          if (row.report_url) addLink(card,row.report_url,'Open submitted scan ↗');
          const check = element('button','Check result','secondary'); check.type = 'button';
          check.addEventListener('click',async () => {
            if (busy || (manualDirty && !confirm('Discard unsaved manual findings before loading the result?'))) return;
            busy = true; check.disabled = true; updateButton();
            try {render(await api('/api/urlscan-result',{case_id:report.case_id}));}
            catch (error) {message(error.message);}
            finally {busy = false; check.disabled = false; updateButton();}
          });
          card.append(check);
        }
      } else {
      card.append(element('p',row.findings.search_scope || 'Historical scan search', 'muted'));
      facts(card,[['Existing scans returned (up to 5)',row.findings.match_count_returned],['Search query',row.findings.search_query]]);
      if (!row.findings.recent_scans.length) card.append(element('p','No scans matched this query for your account. This is not a clean verdict or evidence that urlscan has no records in other search scopes. No new scan was submitted.'));
      if (report.mode === 'live' && row.findings.search_url) addLink(card,row.findings.search_url,'Review this search on URLScan ↗');
      }
      for (const scan of row.findings.recent_scans) {
        const section = element('section', undefined, 'scan');
        section.append(element('h3',scan.page?.title || 'Scan Result'));
        section.append(element('p','URLScan Verdict: ' + ProviderTerms.urlscanVerdict(scan.verdicts?.urlscan),'finding-headline'));
        section.append(element('h4','Summary'));
        if (scan.summary_text) section.append(element('p',scan.summary_text,'provider-summary'));
        section.append(element('p','To complete this API summary, add the submitted indicator and main-domain scan counts, Google Safe Browsing and Current DNS A record under Additional data. Tick its notes checkbox to include them.','hint'));
        facts(section, [
          ['Submission (UTC)',scan.task?.time],['Submitted URL',scan.task?.url],['Effective URL',scan.page?.url],
          ['Main IP',scan.page?.ip],['Main domain',scan.page?.domain],['Page Title',scan.page?.title],['City',scan.page?.city],['Cisco Umbrella rank',scan.page?.umbrellaRank],['Domain age (days)',scan.page?.domainAgeDays],['ASN',scan.page?.asn],['Autonomous System',scan.page?.asnname],['Country',scan.page?.country],['HTTP status',scan.page?.status],['Server',scan.page?.server],['TLS certificate: Issued by',scan.page?.tlsIssuer],['Issued on',scan.page?.tlsValidFrom],['Valid for (days)',scan.page?.tlsValidDays],
          ['HTTP transactions',scan.http_transactions ?? scan.stats?.requests],['IPs',scan.contacted?.ips?.length],['Countries',scan.contacted?.countries?.length],['Domains',scan.contacted?.domains?.length]
        ]);
        section.append(element('h4','Page Statistics'));
        facts(section,[['Requests',scan.http_transactions ?? scan.stats?.requests],['HTTPS (%)',scan.stats?.securePercentage],['IPv6 (%)',scan.stats?.IPv6Percentage],['Transfer (bytes)',scan.stats?.encodedDataLength],['Size (bytes)',scan.stats?.dataLength],['Cookies',scan.cookies],['Page URL History',scan.redirects]
        ]);
        const verdictDetails = element('details'); verdictDetails.append(element('summary','Verdicts'));
        for (const [key,title] of [['urlscan','URLScan'],['community','Community'],['engines','Engines'],['overall','Overall (combined)']]) {
          const verdict = scan.verdicts?.[key];
          if (verdict) { verdictDetails.append(element('h4',title)); facts(verdictDetails,[['Malicious',verdict.malicious],['Score',verdict.score],['Categories',verdict.categories],['Has verdicts',verdict.hasVerdicts]]); }
        }
        verdictDetails.append(element('p','Assistant note: No classification is not a benign verdict. Overall combines signals and is not the same field as the URLScan verdict.','muted'));
        section.append(verdictDetails);
        if (scan.detail_error) section.append(element('p','Detail retrieval: ' + scan.detail_error));
        if (report.mode === 'live') { addLink(section,scan.report_url,'Open provider report ↗'); addLink(section,scan.screenshot,'Open provider screenshot ↗'); }
        card.append(section);
      }
    } else if (name === 'abuseipdb' && row.findings) {
      const f = {...row.findings,country:row.findings.countryName || row.findings.countryCode};
      if (f.lastReportedAt) f.lastReportedAt = observationDate(f.lastReportedAt);
      renderAbuseFindings(card,f);
      if (f.isTor != null) facts(card,[['Tor Exit Node',f.isTor]]);
      if (row.report_url && report.mode === 'live') addLink(card,row.report_url,'Open provider report ↗');
    } else if (name === 'hybridanalysis' && row.findings) {
      const reports = [...(row.findings.reports || [])].sort((a,b) => Number(!a.verdict) - Number(!b.verdict));
      if (reports.length > 10) card.append(element('p','Showing 10 of ' + reports.length + ' returned reports; reports with verdicts first. Full results are in JSON/CSV.','hint'));
      for (const item of reports.slice(0,10)) {
        const section = element('section',undefined,'scan');
        facts(section,[['Verdict',item.verdict],['Threat Score',item.threat_score],['SHA256',item.sha256],['Environment',item.environment_description || item.environment_id],['Analysis status',item.state],['Analysis error',item.error_type],['Analysis Start Time',item.analysis_start_time]]);
        if (report.mode === 'live' && item.report_url) addLink(section,item.report_url,'Open Hybrid Analysis report ↗');
        card.append(section);
      }
    } else if (row.findings) {
      const values = Object.entries(row.findings).map(([key,value]) => {
        if (key === 'last_analysis_date' && typeof value === 'number') return ['Last analysis (UTC)',new Date(value * 1000).toISOString()];
        const label = ProviderTerms.fields[name]?.[key] || key.replaceAll('_',' ').replace(/([a-z])([A-Z])/g,'$1 $2');
        return [label,key === 'abuseConfidenceScore' && typeof value === 'number' ? value + '%' : value];
      });
      facts(card,values);
      if (row.report_url && report.mode === 'live') addLink(card,row.report_url,'Open provider report ↗');
    }
    if (row.findings) {
      const details = element('details');
      details.append(element('summary','Provider Data (API Fields)'),element('pre',JSON.stringify(row.findings,null,2)));
      card.append(details);
    }
    const add = element('button','Add findings','secondary'); add.type = 'button';
    add.addEventListener('click',() => {chooseManualSource(name); showResultsView('findings'); $('manualPanel').open = true; $('manualPanel').scrollIntoView({behavior:'smooth'});});
    if (manualSources.find(source => source.id === name)?.manual !== false) card.append(add);
    const remove = element('button','Remove source','secondary'); remove.type = 'button';
    remove.addEventListener('click',() => removeFinding(name)); card.append(remove);
    $('providerResults').append(card);
  }
}

async function removeFinding(source,manualIndex) {
  if (busy || (manualDirty && !confirm('Discard unsaved changes?'))) return;
  if (!confirm('Remove this ' + (manualIndex == null ? 'API source' : 'manual entry') + ' from current findings and notes? This updates the saved findings, notes and exports.')) return;
  busy = true;
  try {render(await api('/api/remove-finding',{case_id:currentCase,source,manual_index:manualIndex,expected_updated_at:currentReport.reviewed_at || currentReport.collection.completed_at}));}
  catch(error) {message(error.message);}
  finally {busy = false;updateButton();}
}
function editManualFinding(index) {
  if (busy || (manualDirty && !confirm('Discard unsaved changes?'))) return;
  clearAttachment();
  const item = currentReport.manual_evidence[index];
  $('manualSource').value = item.source; drawManualFields(); editingManualIndex = index; updateFindingMethod();
  fieldOverrides = {...item.field_overrides};
  for (const input of $('structuredFields').querySelectorAll('[data-field]')) {
    const value = item.fields?.[input.dataset.field]; input.value = value == null ? '' : typeof value === 'object' ? JSON.stringify(value) : String(value);
    input.dispatchEvent(new Event('input',{bubbles:true}));
  }
  $('manualTime').value = item.observed_at; $('manualUrl').value = item.fields?.task_url || item.report_url;
  $('manualAdditional').value = item.additional_data || ''; $('includeAdditional').checked = !!item.include_additional_in_notes;
  $('manualOutcome').value = item.review_status || 'recorded';
  const add = [...$('structuredFields').querySelectorAll('button')].find(button => button.textContent === 'Add field');
  for (const custom of item.custom_fields || []) {
    add.click(); const row = customFieldRows.at(-1); row.key.value = custom.key; row.value.value = custom.value; row.include.checked = custom.include_in_notes;
  }
  $('saveManual').textContent = 'Save Changes'; $('cancelManualEdit').hidden = false;
  $('manualStatus').textContent = 'Editing saved entry. Existing attachments are retained.';
  $('manualPanel').open = true; $('manualPanel').scrollIntoView({behavior:'smooth'}); manualDirty = true;
}
$('cancelManualEdit').addEventListener('click',() => {if (manualDirty && !confirm('Discard these edits?')) return; clearAttachment(); drawManualFields(); manualDirty = false; $('manualStatus').textContent = '';});

$('collectForm').addEventListener('submit', async event => {
  event.preventDefault();
  if (busy || $('collectButton').disabled) return;
  if (noteDirty || noteSaving) {message('Save or cancel your case note edits first.'); return;}
  if (manualDirty && !confirm('Discard unsaved manual findings and start another lookup?')) return;
  const body = {indicator:$('indicator').value.trim(),mode:'live',sources:selection(),manual_sources:selection(true),event_ref:$('eventRef').value.trim(),urlscan_options:urlscanOptions()};
  busy = true;
  $('historyButton').disabled = true;
  message('');
  $('results').hidden = true;
  $('progress').hidden = false;
  $('progressText').textContent = body.sources.length ? 'Collecting API findings from ' + body.sources.map(id => detection.sources.find(s => s.id === id).label).join(', ') + '. Your manual checklist will follow.' : 'Preparing the case and manual collection checklist…';
  $('collectForm').querySelectorAll('input,select,button').forEach(control => control.disabled = true);
  try {
    render(await api('/api/collect',body));
    $('results').scrollIntoView({behavior:'smooth'});
  } catch (error) {message(error.message);}
  finally {
    busy = false;
    $('historyButton').disabled = false;
    $('progress').hidden = true;
    $('eventRef').disabled = false;
    $('indicator').disabled = false;
    drawSources();

    updateButton();
  }
});
async function downloadArtifact(name, filename = name) {
  try {
    const response = await fetch('/api/download',{method:'POST',headers:{'Content-Type':'application/json','X-Session-Token':token},body:JSON.stringify({name,case_id:currentCase})});
    if (!response.ok) throw new Error('Unable to download this artifact');
    const url = URL.createObjectURL(await response.blob());
    const link = document.createElement('a'); link.href = url; link.download = filename; link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (error) {message(error.message);}
}
for (const button of document.querySelectorAll('[data-download]')) button.addEventListener('click',() => downloadArtifact(button.dataset.download));


$('closeHistory').addEventListener('click', () => $('history').close());
$('historyButton').addEventListener('click', async () => {
  $('history').showModal();
  $('historyRows').replaceChildren();
  $('historySearch').value = '';
  $('historyHint').textContent = 'Verifying saved case packages…';
  try {
    const data = await api('/api/history', {});
    $('historyHint').textContent = (data.skipped ? data.skipped + ' unavailable collections. ' : '') + (data.truncated ? 'Recent collections shown.' : 'Select an indicator to resume.');
    const parents = new Set(data.cases.map(item => item.derived_from).filter(Boolean));
    for (const item of data.cases.filter(item => !parents.has(item.case_id))) {
      const button = element('button', (item.event_ref || 'Unassigned') + ' · ' + item.indicator.value + ' · ' + (item.mode === 'mock' ? 'Test record' : 'Live') + ' · ' + item.completed_at.slice(0,16).replace('T',' ') + ' UTC', 'case-button secondary');
      button.addEventListener('click', async () => {
        try { if (manualDirty && !confirm('Discard unsaved manual findings and open this collection?')) return; const data = await api('/api/open', {case_id:item.case_id}); render(data); $('history').close(); }
        catch (error) { $('historyHint').textContent = error.message; }
      });
      $('historyRows').append(button);
    }
  } catch (error) { $('historyHint').textContent = error.message; }
});

$('manualForm').addEventListener('submit', async event => {
  event.preventDefault();
  if ($('findingMethod').value === 'api') {$('collectProvider').click(); return;}
  if (!currentReport || busy) return;
  busy = true; updateButton(); $('historyButton').disabled = true;
  $('manualForm').querySelectorAll('input,textarea,select,button').forEach(control => control.disabled = true);
  const button = $('saveManual'); button.disabled = true;
  $('manualStatus').textContent = 'Saving observation…';
  try {
    if (imageLoading) throw new Error('Wait for the screenshot preview to finish');
    const file = selectedAttachment;
    const acquisition = attachmentMethod;
    if (file && file.size > 10 * 1024 * 1024) throw new Error('Screenshot must be at most 10 MiB');
    let png;
    if (file) png = await new Promise((resolve,reject) => {
      const reader = new FileReader(); reader.onload = () => resolve(String(reader.result).split(',')[1]);
      reader.onerror = () => reject(new Error('Unable to read screenshot')); reader.readAsDataURL(file);
    });
    const record = {source:$('manualSource').value, indicator:currentReport.indicator.value,
      observed_at:$('manualTime').value, report_url:$('manualUrl').value, observation:''};
    record.additional_data = $('manualAdditional').value.trim();
    record.include_additional_in_notes = $('includeAdditional').checked;
    record.field_overrides = {...fieldOverrides};
    record.custom_fields = customFieldRows.map(row => ({key:row.key.value.trim(),value:row.value.value,include_in_notes:row.include.checked}));
    record.fields = {};
    for (const input of $('structuredFields').querySelectorAll('[data-field]')) record.fields[input.dataset.field] = input.value.trim() === '' ? null : input.type === 'number' ? Number(input.value) : input.value.trim();
    record.review_status = $('manualOutcome').value;
    if (record.source === 'virustotal') record.template_version = '1.3';
    if (record.source === 'urlscan') record.template_version = '1.5';
    if (record.source === 'abuseipdb') record.template_version = '1.6';
    const attachment = selectedArtifact;
    let artifact;
    if (attachment) {
      if (attachment.size > 5*1024*1024) throw new Error('Additional artifact must be at most 5 MiB');
      const data = await new Promise((resolve,reject) => {const reader = new FileReader(); reader.onload = () => resolve(String(reader.result).split(',')[1]); reader.onerror = reject; reader.readAsDataURL(attachment);});
      artifact = {name:attachment.name,data};
    }
    const result = await api('/api/manual',{case_id:currentCase,record,png,acquisition,artifact,edit_index:editingManualIndex,expected_updated_at:currentReport.reviewed_at || currentReport.collection.completed_at});
    render(result);
    $('manualStatus').textContent = 'Findings saved. Notes and exports updated.';
    if (workspacePreferences.collapse_after_save) $('manualPanel').open = false;
  } catch (error) { $('manualStatus').textContent = error.message; }
  finally { busy = false; $('historyButton').disabled = false; $('manualForm').querySelectorAll('input,textarea,select,button').forEach(control => control.disabled = false); updateButton(); }
});

function clearAttachment() {
  ++imageVersion; imageLoading = false; selectedAttachment = null;
  selectedArtifact = null; $('artifactSelection').hidden = true; $('artifactStatus').textContent = '';
  if (previewUrl) URL.revokeObjectURL(previewUrl);
  previewUrl = null; $('evidenceFile').value = '';
  $('screenshotPreview').removeAttribute('src'); $('screenshotPreview').hidden = true;
  $('removeScreenshot').hidden = true; $('imageStatus').textContent = '';
}
async function selectAttachment(file, method) {
  if (busy) return;
  const version = ++imageVersion; imageLoading = true;
  $('attachmentPanel').open = true;
  $('imageStatus').textContent = 'Checking screenshot…';
  let url;
  try {
    if (!file || file.size > 10 * 1024 * 1024) throw new Error('Choose one PNG up to 10 MiB.');
    const bytes = new Uint8Array(await file.slice(0,24).arrayBuffer());
    if (bytes.length < 24 || ![137,80,78,71,13,10,26,10].every((byte,i) => bytes[i] === byte)) throw new Error('Only PNG screenshots are supported. Save the image as PNG and try again.');
    const view = new DataView(bytes.buffer); const width = view.getUint32(16); const height = view.getUint32(20);
    if (!width || !height || width * height > 40000000) throw new Error('Screenshot exceeds 40 megapixels or has invalid dimensions.');
    url = URL.createObjectURL(file); const image = new Image(); image.src = url; await image.decode();
    if (version !== imageVersion) { URL.revokeObjectURL(url); return; }
    $('attachmentPanel').open = true;
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    manualDirty = true; selectedAttachment = file; attachmentMethod = method; previewUrl = url;
    $('screenshotPreview').src = url; $('screenshotPreview').hidden = false; $('removeScreenshot').hidden = false;
    $('evidenceFile').value = '';
    $('imageStatus').textContent = (file.name || 'Pasted image') + ' · ' + method + ' · ' + width + ' × ' + height + ' · ' + Math.ceil(file.size/1024) + ' KiB · original image';
  } catch (error) {
    if (url) URL.revokeObjectURL(url);
    if (version === imageVersion) {
      $('evidenceFile').value = '';
      $('imageStatus').textContent = (error.message || 'Unable to decode PNG screenshot.') + (selectedAttachment ? ' Previous screenshot retained.' : '');
    }
  } finally { if (version === imageVersion) imageLoading = false; }
}
function selectEvidenceFile(file, method) {
  if (busy || !file) return;
  if (/\.png$/i.test(file.name) || file.type === 'image/png') {selectAttachment(file,method); return;}
  $('attachmentPanel').open = true;
  if (!/\.(pdf|txt|json|csv|log)$/i.test(file.name) || file.size > 5*1024*1024) {
    $('imageStatus').textContent = 'Choose a PNG, or a PDF, TXT, JSON, CSV or LOG up to 5 MiB. Existing attachments retained.';
    $('evidenceFile').value = ''; return;
  }
  selectedArtifact = file; manualDirty = true;
  $('artifactStatus').textContent = file.name + ' · ' + Math.ceil(file.size/1024) + ' KiB';
  $('artifactSelection').hidden = false;
  $('evidenceFile').value = '';
}
$('evidenceFile').addEventListener('change',event => {const file = event.target.files[0]; if (file) selectEvidenceFile(file,'file');});
$('removeArtifact').addEventListener('click',() => {
  if (busy) return;
  selectedArtifact = null; manualDirty = true; $('artifactSelection').hidden = true; $('artifactStatus').textContent = '';
});
$('removeScreenshot').addEventListener('click',() => {if (!busy) {const artifact = selectedArtifact; manualDirty = true; clearAttachment(); if (artifact) selectEvidenceFile(artifact,'file');}});
document.addEventListener('paste',event => {
  if (busy || !currentReport || $('manualEntry').hidden || $('findingsView').hidden || !$('manualPanel').open || document.querySelector('dialog[open]')) return;
  const images = [...(event.clipboardData?.items || [])].filter(item => item.kind === 'file' && item.type.startsWith('image/'));
  if (!images.length) return;
  event.preventDefault();
  $('attachmentPanel').open = true;
  if (images.length !== 1) { $('imageStatus').textContent = 'Paste one screenshot at a time.'; return; }
  selectAttachment(images[0].getAsFile(),'clipboard');
});
const drop = $('screenshotDrop');
drop.addEventListener('click',event => {if (event.target === drop || event.target.tagName === 'P') drop.focus();});
drop.addEventListener('dragover',event => {event.preventDefault(); drop.classList.add('dragging');});
drop.addEventListener('dragleave',() => drop.classList.remove('dragging'));
drop.addEventListener('drop',event => {
  event.preventDefault(); drop.classList.remove('dragging');
  if (busy) return;
  const files = [...event.dataTransfer.files];
  if (files.length !== 1) { $('imageStatus').textContent = 'Drop one file at a time.'; return; }
  selectEvidenceFile(files[0],'drop');
});

function renderParsedEditor(parent, parsed, updatePreview) {
  const editor = element('details',undefined,'field-editor'); editor.open = editFieldsEnabled;
  editor.append(element('summary','Edit Extracted Fields'));
  editor.addEventListener('toggle',() => {editFieldsEnabled = editor.open;});
  editor.append(element('p','Corrections apply to saved findings and notes. Re-pasting keeps your corrections; Reset uses the parsed value.','hint'));
  const grid = element('div',undefined,'edit-field-grid');
  const available = Object.entries(parsed.labels).filter(([key]) => !['report_text','parse_warnings','ipAddress'].includes(key));
  const shown = new Set();
  const addRow = (key,label) => {
    shown.add(key);
    const row = element('label',label); const isCount = ['abuseConfidenceScore','totalReports','numDistinctUsers'].includes(key);
    const input = element(key === 'isWhitelisted' ? 'select' : isCount ? 'input' : 'textarea');
    if (key === 'isWhitelisted') {
      for (const [value,text] of [['','Not recorded'],['true','Yes'],['false','No']]) {const option = element('option',text); option.value = value; input.append(option);}
    } else {input.type = isCount ? 'number' : 'text'; input.dataset.textLimit = '12000'; if (isCount) {input.min = '0';input.step = '1';input.max = key === 'abuseConfidenceScore' ? '100' : String(Number.MAX_SAFE_INTEGER);}}
    input.setAttribute('aria-label',label);
    const initial = Object.hasOwn(fieldOverrides,key) ? fieldOverrides[key] : parsed.fields[key];
    input.value = initial == null ? '' : String(initial);
    input.addEventListener('input',() => {fieldOverrides[key] = input.value === '' ? null : isCount ? Number(input.value) : key === 'isWhitelisted' ? input.value === 'true' : input.value; manualDirty = true; updatePreview();});
    const reset = element('button','Reset','secondary'); reset.type = 'button'; reset.setAttribute('aria-label','Reset ' + label);
    reset.addEventListener('click',() => {delete fieldOverrides[key]; input.value = parsed.fields[key] == null ? '' : String(parsed.fields[key]); input.setCustomValidity(''); manualDirty = true; updatePreview();});
    row.append(input,reset); grid.append(row);
  };
  for (const [key,label] of available) {
    if ((parsed.fields[key] != null && parsed.fields[key] !== '') || Object.hasOwn(fieldOverrides,key)) addRow(key,label);
  }
  const toolbar = element('div',undefined,'add-parsed-field');
  const select = element('select'); select.setAttribute('aria-label','Optional extracted field');
  const refresh = () => {
    select.replaceChildren();
    for (const [key,label] of available) if (!shown.has(key)) {const option = element('option',label); option.value = key; select.append(option);}
    toolbar.hidden = !select.options.length;
  };
  const add = element('button','Add field','secondary'); add.type = 'button';
  add.addEventListener('click',() => {const key = select.value; if (!key) return; fieldOverrides[key] = null; addRow(key,parsed.labels[key]); refresh(); manualDirty = true;});
  toolbar.append(select,add); refresh();
  editor.append(grid,toolbar); parent.append(editor);
}
function addCustomFieldEditor(parent) {
  const editor = element('details',undefined,'field-editor'); editor.append(element('summary','Add Or Edit Additional Fields'));
  editor.append(element('p','Add a field name and value. Select In notes to include it in the triage note; every field is saved in JSON/CSV.','hint'));
  const rows = element('div'); const add = element('button','Add field','secondary'); add.type = 'button';
  add.addEventListener('click',() => {
    if (customFieldRows.length >= 30) return;
    const row = element('div',undefined,'custom-field-row');
    const keyLabel = element('label','Field name'); const key = element('input'); key.dataset.textLimit = '100'; key.required = true; keyLabel.append(key);
    const valueLabel = element('label','Value'); const value = element('textarea'); value.rows = 2; value.dataset.textLimit = '12000'; valueLabel.append(value);
    const includeLabel = element('label','In notes','checkbox-label'); const include = element('input'); include.type = 'checkbox'; includeLabel.prepend(include);
    const remove = element('button','Remove','secondary'); remove.type = 'button';
    const record = {key,value,include}; customFieldRows.push(record);
    remove.addEventListener('click',() => {customFieldRows = customFieldRows.filter(item => item !== record);row.remove();manualDirty = true;});
    row.append(keyLabel,valueLabel,includeLabel,remove); rows.append(row); key.focus(); manualDirty = true;
  });
  editor.append(rows,add); parent.append(editor);
}
function drawManualFields() {
  editingManualIndex = null; $('saveManual').textContent = 'Save Findings'; $('cancelManualEdit').hidden = true;
  fieldOverrides = {}; customFieldRows = []; editFieldsEnabled = false;
  const source = sourceSettings.find(s => s.id === $('manualSource').value);
  $('structuredFields').replaceChildren(); $('manualLinks').replaceChildren(); $('providerApiStatus').textContent = '';
  const urlscan = source?.id === 'urlscan';
  $('additionalSourceHint').hidden = !urlscan;
  $('additionalSourceHint').textContent = urlscan ? 'Missing from the API result: times the submitted IP/URL was scanned; times the main domain was scanned; Google Safe Browsing; Current DNS A record (including ASN, if shown). Copy these from the URLScan report into Additional data, then tick “Include additional data in OSINT notes” to add them to the note. Skip anything already pasted in Summary.' : '';
  $('manualAdditional').placeholder = urlscan ? 'Submitted indicator scanned: … times\nMain domain scanned: … times\nGoogle Safe Browsing: …\nCurrent DNS A record: …' : 'Other analyst-provided information for this source.';
  if (!source) return;
  $('findingMethod').value = source.manual === false ? 'api' : 'manual';
  $('providerVisibility').value = '';
  updateFindingMethod();
  if (source.link) {
    addLink($('manualLinks'),source.link.url,source.id === 'urlscan' ? (source.actionLabel || 'Open scan form') + ' ↗' : source.link.direct ? 'Open ' + (source.manual_label || source.label) + ' report / search ↗' : 'Open ' + (source.manual_label || source.label) + ' · paste indicator on site ↗');
    $('manualUrl').value = source.id === 'urlscan' ? currentReport?.sources.urlscan?.report_url || '' : source.link.url;
  }
  $('manualUrlLabel').textContent = source.id === 'anyrun' ? 'Task URL' : 'Provider report URL';
  const groups = new Map();
  for (const field of source.fields || []) {
    const label = element('label',field.label + (field.required ? ' *' : ''));
    if (['urlscan','abuseipdb','sucuri','centralops'].includes(source.id)) label.style.gridColumn = '1 / -1';
    const numeric = ['count','integer','percent'].includes(field.type);
    const input = element(numeric ? 'input' : 'textarea');
    input.dataset.field = field.key; input.setAttribute('aria-label',field.label);
    if (!numeric) input.rows = ['urlscan','abuseipdb'].includes(source.id) ? 14 : field.type === 'multiline' ? 3 : 2;
    else input.type = ['count','integer','percent'].includes(field.type) ? 'number' : 'text';
    if (input.type === 'number') {input.step = '1'; if (field.type !== 'integer') input.min = '0'; if (field.type === 'percent') input.max = '100';}
    const limit = ['urlscan','abuseipdb'].includes(source.id) ? 30000 : 12000;
    input.addEventListener('input', () => input.setCustomValidity(!numeric && input.value.length > limit ? field.label + ': maximum ' + limit.toLocaleString() + ' characters. Shorten this value before saving.' : ''));
    input.placeholder = 'Not recorded';
    input.dataset.requiredFinding = field.required ? 'true' : 'false';
    input.required = !!field.required && $('manualOutcome').value === 'recorded';
    label.append(input);
    if (field.hint) {const hint = element('small',field.hint,'hint'); hint.id = 'field-hint-' + field.key; input.setAttribute('aria-describedby',hint.id); label.append(hint);}
    let parent = $('structuredFields');
    if (field.group) {
      if (!groups.has(field.group)) {
        const group = element('details',undefined,'manual-field-group'); group.open = field.group === 'Summary';
        group.append(element('summary',field.group + ' (optional)'));
        const fields = element('div'); group.append(fields); parent.append(group); groups.set(field.group,fields);
      }
      parent = groups.get(field.group);
    }
    parent.append(label);
    if (source.id === 'abuseipdb' && field.key === 'report_text') {
      const preview = element('section',undefined,'manual-field-group'); preview.setAttribute('aria-live','polite');
      parent.append(preview);
      let request = 0, pending;
      input.addEventListener('input',() => {
        clearTimeout(pending); const generation = ++request;
        if (!input.value.trim()) {preview.replaceChildren(); return;}
        preview.replaceChildren(element('p','Reading pasted report…','hint'));
        pending = setTimeout(async () => {
          try {
            const parsed = await api('/api/abuseipdb-preview',{text:input.value,indicator:currentReport.indicator.value});
            if (generation !== request || !preview.isConnected) return;
            preview.replaceChildren(element('h4','Extracted Findings'));
            const findings = element('div'); preview.append(findings);
            const updatePreview = () => {findings.replaceChildren();renderAbuseFindings(findings,{...parsed.fields,...fieldOverrides},parsed.labels);};
            updatePreview();
            renderParsedEditor(preview,parsed,updatePreview);
            for (const warning of parsed.warnings) preview.append(element('p',warning,'hint'));
          } catch (error) {if (generation === request && preview.isConnected) preview.replaceChildren(element('p',error.message,'notice'));}
        },300);
      });
    }
  }
  addCustomFieldEditor($('structuredFields'));
}
function chooseManualSource(id) {
  if (busy) return;
  if (manualDirty && !confirm('Discard unsaved findings before switching provider?')) { $('manualSource').value = previousManualSource; return; }
  $('manualForm').reset(); clearAttachment(); manualDirty = false;
  $('manualSource').value = id; previousManualSource = id; drawManualFields();
  $('manualTime').value = new Date().toISOString();
}
$('manualSource').addEventListener('change',() => chooseManualSource($('manualSource').value));
$('manualForm').addEventListener('input',event => {if (!['manualSource','findingMethod','providerVisibility'].includes(event.target.id)) manualDirty = true;});
$('manualForm').addEventListener('change',event => {if (!['manualSource','findingMethod','providerVisibility'].includes(event.target.id)) manualDirty = true;});
window.addEventListener('beforeunload',event => {if (manualDirty || noteDirty || noteSaving || busy) {event.preventDefault(); event.returnValue = '';}});
function drawManualQueue(report) {
  const planned = (report.collection_plan?.manual_sources || []).filter(name => !(report.manual_evidence || []).some(item => item.source === name));
  $('manualQueuePanel').hidden = planned.length === 0;
  $('manualQueue').replaceChildren();
  for (const name of planned) {
    const source = sourceSettings.find(s => s.id === name); if (!source) continue;
    const recorded = (report.manual_evidence || []).filter(m => m.source === name);
    const row = element('div',undefined,'manual-task');
    row.append(element('strong',source.manual_label || source.label),element('span',recorded.length ? ({recorded:'Findings recorded',no_results:'No results recorded',unavailable:'Access limitation recorded'}[recorded[recorded.length-1].review_status] || 'Observation recorded') : 'Awaiting manual review','status'));
    if (source.link) addLink(row,source.link.url,source.id === 'urlscan' ? (source.actionLabel || 'Open scan form') + ' ↗' : source.link.direct ? 'Open report / search ↗' : 'Open site · paste indicator ↗');
    const button = element('button',recorded.length ? 'Add observation' : 'Enter findings','secondary'); button.type = 'button';
    button.addEventListener('click',() => {chooseManualSource(name); showResultsView('findings'); $('manualPanel').open = true; $('manualPanel').scrollIntoView({behavior:'smooth'});});
    row.append(button); $('manualQueue').append(row);
  }
}
api('/api/history',{}).then(data => {
  for (const ref of [...new Set(data.cases.map(c => c.event_ref).filter(Boolean))]) {const option = element('option'); option.value = ref; $('eventOptions').append(option);}
}).catch(() => {});

$('eventBundle').addEventListener('click',async () => {
  if (noteDirty || noteSaving) { message('Save your case note before exporting.'); return; }
  const button = $('eventBundle'); button.disabled = true;
  try {
    const response = await fetch('/api/event-bundle',{method:'POST',headers:{'Content-Type':'application/json','X-Session-Token':token},body:JSON.stringify({event_ref:currentReport.event_ref})});
    if (!response.ok) {const error = await response.json(); throw new Error(error.error || 'Unable to export case');}
    const url = URL.createObjectURL(await response.blob()); const link = document.createElement('a');
    link.href = url; link.download = currentReport.event_ref + '.zip'; link.click(); setTimeout(() => URL.revokeObjectURL(url),1000);
  } catch (error) {message(error.message);} finally {button.disabled = false;}
});

function openManualTabs(settings, names, hint) {
  const container = $(hint);
  container.replaceChildren();
  const sources = settings.filter(source => names.includes(source.id) && source.link);
  let opened = 0;
  for (const source of sources) {
    let target;
    try {
      const url = new URL(source.link.url);
      if (!['https:', 'http:'].includes(url.protocol)) continue;
      // noopener in window.open's features returns null even for successful opens.
      // Open a blank tab first, detach its opener, then navigate to the provider.
      target = window.open('about:blank', '_blank');
      if (target) {
        target.opener = null;
        target.location.replace(url.href);
        opened++;
      }
    } catch { if (target) target.close(); }
    const row = element('span', undefined, 'manual-tab-link');
    const action = source.id === 'urlscan' ? (source.actionLabel || 'Open scan form') : source.link.direct ? 'Open report / search' : 'Open site · paste indicator';
    addLink(row, source.link.url, (source.manual_label || source.label) + ' · ' + action + ' ↗');
    container.append(row);
  }
  const status = element('span', sources.length ?
    (opened === sources.length ? 'Opened ' + opened + ' provider tab(s). Links remain below.' :
      'Opened ' + opened + ' of ' + sources.length + ' tabs. Your browser blocked the others; open them individually below.') :
    'Select a manual source first.');
  container.prepend(status);
}
$('openManualTabs').addEventListener('click',() => openManualTabs(urlscanLinks(detection?.sources || [],detection || {},urlscanOptions()),selection(true),'tabsHint'));
$('openQueueTabs').addEventListener('click',() => openManualTabs(sourceSettings,(currentReport?.collection_plan?.manual_sources || []).filter(name => !(currentReport?.manual_evidence || []).some(item => item.source === name)),'queueTabsHint'));

$('copyNotes').addEventListener('click',async () => {
  try {await navigator.clipboard.writeText($('triagePreview').value); $('notesStatus').textContent = 'Triage notes copied.';}
  catch { $('triagePreview').focus(); $('triagePreview').select(); $('notesStatus').textContent = 'Notes selected. Press Ctrl+C to copy.'; }
});


function showResultsView(name) {
  for (const view of ['findings','notes']) {
    const active = name === view;
    $(view + 'View').hidden = !active;
    $(view + 'Tab').setAttribute('aria-selected',String(active));
    $(view + 'Tab').tabIndex = active ? 0 : -1;
  }
}
for (const name of ['findings','notes']) {
  $(name + 'Tab').addEventListener('click',() => showResultsView(name));
  $(name + 'Tab').addEventListener('keydown',event => {
    if (!['ArrowLeft','ArrowRight','Home','End'].includes(event.key)) return;
    event.preventDefault();
    const next = event.key === 'Home' ? 'findings' : event.key === 'End' ? 'notes' : name === 'findings' ? 'notes' : 'findings';
    showResultsView(next); $(next + 'Tab').focus();
  });
}
$('helpButton').addEventListener('click',() => {location.hash = 'workflow';});
$('historySearch').addEventListener('input',() => {
  const query = $('historySearch').value.trim().toLowerCase();
  for (const row of $('historyRows').children) row.hidden = !row.textContent.toLowerCase().includes(query);
});
updateButton();

$('manualOutcome').addEventListener('change',() => {for (const input of $('structuredFields').querySelectorAll('[data-required-finding]')) input.required = input.dataset.requiredFinding === 'true' && $('manualOutcome').value === 'recorded';});

function showPage(name) {
  const titles = {workspace:'Investigate',workflow:'Workflow',about:'About this workspace'};
  if (!Object.hasOwn(titles,name)) name = 'workspace';
  for (const panel of document.querySelectorAll('[data-page-panel]')) panel.hidden = panel.dataset.pagePanel !== name;
  for (const link of document.querySelectorAll('[data-page]')) {
    if (link.dataset.page === name) link.setAttribute('aria-current','page'); else link.removeAttribute('aria-current');
  }
  $('sectionName').textContent = titles[name];
}
window.addEventListener('hashchange',() => {showPage(location.hash.slice(1)); window.scrollTo({top:0});});
showPage(location.hash.slice(1));


async function refreshCaseWorkspace(report) {
  const caseId = report.case_id;
  $('caseWorkspace').hidden = !report.event_ref;
  if (!report.event_ref) return;
  $('caseHeading').textContent = report.event_ref;
  $('caseIoc').replaceChildren();
  $('caseIocStatus').textContent = 'Loading indicators…';
  try {
    const data = await api('/api/event', {event_ref:report.event_ref});
    if (currentCase !== caseId) return;
    for (const item of data.indicators) {
      for (const [index, collection] of item.collections.entries()) {
        const suffix = item.collections.length > 1 ? ' · Observation ' + (index + 1) : '';
        const button = element('button', item.label + ' · ' + item.indicator.value + suffix, 'secondary ioc-button');
        button.type = 'button'; button.dataset.caseId = collection.case_id;
        button.setAttribute('aria-pressed',String(collection.case_id === caseId));
        button.addEventListener('click',() => switchIoc(collection.case_id));
        $('caseIoc').append(button);
      }
      if (item.indicator.type === report.indicator.type && item.indicator.value === report.indicator.value) {
        $('activeIndicator').textContent = item.label + ' · ' + report.indicator.value;
        $('eventTitle').textContent = 'Case / event: ' + report.event_ref + ' · ' + item.label;
      }
    }
    applyNoteState(data);
    $('copyNotes').disabled = false; $('caseNotesDownload').disabled = false;
    $('caseIocStatus').textContent = data.indicators.length + (data.indicators.length === 1 ? ' indicator' : ' indicators');
  } catch (error) { if (currentCase === caseId) { $('caseIocStatus').textContent = error.message; $('triagePreview').value = 'Unable to load the case note. Reopen the case to retry.'; } }
}
$('addIoc').addEventListener('click', () => {
  if (busy || !currentReport?.event_ref) return;
  if (noteDirty || noteSaving) { message('Save or cancel your case note edits first.'); return; }
  if (manualDirty && !confirm('Discard unsaved manual findings and add another IOC?')) return;
  manualDirty = false;
  $('eventRef').value = currentReport.event_ref;
  sourceChoices.urlscan = 'off';
  $('indicator').value = '';
  $('indicator').dispatchEvent(new Event('input'));
  $('results').hidden = true;
  $('lookupPanel').open = true;
  showPage('workspace');
  $('indicator').focus();
  $('lookupPanel').scrollIntoView({behavior:'smooth'});
});
async function switchIoc(target) {
  if (busy || target === currentCase || (manualDirty && !confirm('Discard unsaved manual findings and switch IOC?'))) return;
  busy = true; updateButton(); $('addIoc').disabled = true;
  try { render(await api('/api/open', {case_id:target})); }
  catch (error) { message(error.message); }
  finally { busy = false; updateButton(); $('addIoc').disabled = false; }
}
$('caseNotesDownload').addEventListener('click',async () => {
  if (noteDirty || noteSaving) { message('Save your case note before downloading.'); return; }
  if (!currentReport?.event_ref) return;
  const button = $('caseNotesDownload'); button.disabled = true;
  try {
    const response = await fetch('/api/case-notes',{method:'POST',headers:{'Content-Type':'application/json','X-Session-Token':token},body:JSON.stringify({event_ref:currentReport.event_ref})});
    if (!response.ok) throw new Error('Unable to generate case note');
    const url = URL.createObjectURL(await response.blob()); const link = element('a');
    link.href = url; link.download = currentReport.event_ref + '-triage-notes.txt'; link.click();
    setTimeout(() => URL.revokeObjectURL(url),1000);
  } catch (error) { message(error.message); } finally { button.disabled = false; }
});

function setNoteEditing(editing) {
  $('triagePreview').readOnly = !editing;
  $('editNotes').hidden = editing;
  $('saveNotes').hidden = !editing;
  $('cancelNotes').hidden = !editing;
  $('restoreNotes').hidden = editing || !noteState?.note_edited;
}
function applyNoteState(data) {
  noteState = data; noteDirty = false;
  $('triagePreview').value = data.triage_notes;
  $('editNotes').disabled = false;
  $('noteMode').textContent = data.note_edited ? 'Analyst edited' : 'Generated from findings';
  $('noteNotice').textContent = data.note_stale ? 'Findings changed since this note was saved. Review your edited note, or restore the generated note.' : '';
  $('noteNotice').hidden = !data.note_stale;
  setNoteEditing(false);
}
$('editNotes').addEventListener('click', () => {setNoteEditing(true); $('triagePreview').focus(); $('notesStatus').textContent = 'Edit the case note, then save. Collected findings stay unchanged.';});
$('triagePreview').addEventListener('input', () => {noteDirty = $('triagePreview').value !== noteState?.triage_notes;});
$('cancelNotes').addEventListener('click', () => {if (!noteDirty || confirm('Discard unsaved note edits?')) {applyNoteState(noteState); $('notesStatus').textContent = '';}});
async function persistNote(reset) {
  if (!noteState || noteSaving || busy) return;
  if (reset && !confirm('Replace your edited note with a fresh note from current findings?')) return;
  noteSaving = true;
  for (const id of ['saveNotes','cancelNotes','restoreNotes','editNotes']) $(id).disabled = true;
  $('triagePreview').readOnly = true;
  try {
    const data = await api(reset ? '/api/case-notes/reset' : '/api/case-notes/save', {event_ref:currentReport.event_ref,text:$('triagePreview').value,note_token:noteState.note_token,generated_digest:noteState.generated_digest});
    applyNoteState(data); $('notesStatus').textContent = reset ? 'Generated note restored.' : 'Case note saved. Case exports use this text.';
  } catch (error) { $('notesStatus').textContent = error.message; if (!reset) $('triagePreview').readOnly = false; }
  finally {noteSaving = false; for (const id of ['saveNotes','cancelNotes','restoreNotes','editNotes']) $(id).disabled = false;}
}
$('saveNotes').addEventListener('click', () => persistNote(false));
$('restoreNotes').addEventListener('click', () => persistNote(true));
function goToCase(view) {
  if (!currentReport) return;
  showPage('workspace'); $('results').hidden = false;
  if (view) {showResultsView(view); $('results').scrollIntoView({behavior:'smooth'});}
  else $('caseWorkspace').scrollIntoView({behavior:'smooth'});
}
$('navCase').addEventListener('click', () => goToCase());
$('navFindings').addEventListener('click', () => goToCase('findings'));
$('navNotes').addEventListener('click', () => goToCase('notes'));
$('switchCase').addEventListener('click', () => $('historyButton').click());
$('sideReturn').addEventListener('click', event => {event.preventDefault(); goToCase('findings');});

$('sourcesButton').addEventListener('click',async () => {
  $('sourceDirectory').showModal(); $('directoryStatus').textContent = 'Loading sources…';
  try {SourceDirectory.render($('directoryRows'), (await api('/api/sources',{})).sources); $('directoryStatus').textContent = '';}
  catch (error) {$('directoryStatus').textContent = error.message;}
});
$('closeSources').addEventListener('click',() => $('sourceDirectory').close());
function updateFindingMethod() {
  const source = sourceSettings.find(s => s.id === $('manualSource').value);
  if (!source) return;
  const editing = editingManualIndex !== null;
  $('findingMethodLabel').hidden = editing || !(source.api && source.manual !== false);
  if (editing || !source.api) $('findingMethod').value = 'manual';
  if (source.manual === false) $('findingMethod').value = 'api';
  const apiMode = $('findingMethod').value === 'api';
  $('manualEntry').hidden = apiMode; $('manualEntry').disabled = apiMode;
  $('providerApiPanel').hidden = !apiMode;
  $('providerVisibilityLabel').hidden = source.id !== 'urlscan';
  $('collectProvider').textContent = source.id === 'urlscan' ? 'Submit new scan' : 'Collect API findings';
  $('collectProvider').disabled = busy || !source.configured || (source.id === 'urlscan' && !$('providerVisibility').value);
  $('providerKeys').hidden = source.configured || !source.key;
  $('providerApiHint').textContent = !source.configured ? 'Add an API key to collect from this source, or use manual entry where available.' : source.id === 'urlscan' ? 'Submit a new scan of ' + scanTarget(currentReport.indicator) + '. Choose its visibility. Use Check result on an existing scan to avoid resubmitting.' : 'Collect this source for the current indicator. Other saved sources and manual findings are retained.';
}
$('findingMethod').addEventListener('change', () => {
  if (manualDirty && $('findingMethod').value === 'api') {
    if (!confirm('Discard unsaved manual findings and switch to API lookup?')) {$('findingMethod').value = 'manual'; return;}
    const sourceId = $('manualSource').value; clearAttachment(); $('manualForm').reset(); $('manualSource').value = sourceId; drawManualFields(); manualDirty = false; $('findingMethod').value = 'api';
  }
  updateFindingMethod();
});
$('providerVisibility').addEventListener('change',updateFindingMethod);
$('providerKeys').addEventListener('click',() => $('settingsButton').click());
$('collectProvider').addEventListener('click',async () => {
  if (busy || noteSaving || $('collectProvider').disabled) return;
  if (noteDirty) {message('Save or cancel your case note edits first.'); return;}
  const source = $('manualSource').value;
  const replace = currentReport.sources[source]?.findings != null;
  if (replace && !confirm('Replace the saved API findings for this source with a fresh lookup? Manual entries are retained.')) return;
  busy = true; updateButton(); updateFindingMethod(); $('manualSource').disabled = true; $('findingMethod').disabled = true;
  $('providerApiStatus').textContent = source === 'urlscan' ? 'Submitting and retrieving the scan…' : 'Collecting provider findings…';
  try {
    const result = await api('/api/collect-source',{case_id:currentCase,source,replace,expected_updated_at:currentReport.reviewed_at || currentReport.collection.completed_at,urlscan_options:{action:'scan',visibility:$('providerVisibility').value || null}});
    render(result); showResultsView('findings'); $('providerResults').scrollIntoView({behavior:'smooth'}); message('API findings saved.');
  } catch (error) {$('providerApiStatus').textContent = error.message;}
  finally {busy = false; $('manualSource').disabled = false; $('findingMethod').disabled = false; updateButton(); updateFindingMethod();}
});

// Enter in a single-line metadata control must not accidentally save the form.
$('manualForm').addEventListener('keydown', event => {
  if (event.key === 'Enter' && event.target.tagName === 'INPUT') event.preventDefault();
});

$('manualForm').addEventListener('input', event => {
  const input = event.target;
  const limit = Number(input.dataset.textLimit || 0);
  if (limit) input.setCustomValidity(input.value.length > limit ? 'Maximum ' + limit.toLocaleString() + ' characters. Shorten this value before saving.' : '');
});

// Workspace preferences affect generated notes; analyst-edited notes stay intact.
let workspacePreferences = {note_order:'size', source_order:[], collapse_after_save:true, compact_layout:false};
let preferenceSources = [];
let draftOrder = [];
function applyWorkspacePreferences(value) {
  workspacePreferences = value;
  document.body.classList.toggle('compact-layout', value.compact_layout);
}
function drawPreferenceOrder() {
  const parent = $('sourceOrderRows'); parent.replaceChildren();
  parent.hidden = $('noteOrderMode').value !== 'custom';
  draftOrder = ['rdap', ...draftOrder.filter(id => id !== 'rdap')];
  draftOrder.forEach((id,index) => {
    const row = element('div',undefined,'source-order-row');
    const label = preferenceSources.find(source => source.id === id)?.label || id;
    row.append(element('span',label));
    if (id === 'rdap') row.append(element('small','Always First','hint'));
    else for (const [text,delta] of [['Move Up',-1],['Move Down',1]]) {
      const button = element('button',text,'secondary'); button.type = 'button';
      button.setAttribute('aria-label',text + ' ' + label);
      button.disabled = index + delta < 1 || index + delta >= draftOrder.length;
      button.addEventListener('click',() => {const target=index+delta; [draftOrder[index],draftOrder[target]]=[draftOrder[target],draftOrder[index]];drawPreferenceOrder();});
      row.append(button);
    }
    parent.append(row);
  });
}
$('preferencesButton').addEventListener('click',async () => {
  $('preferencesDialog').showModal(); $('preferencesStatus').textContent = 'Loading settings…';
  try {
    const data = await api('/api/preferences',{}); applyWorkspacePreferences(data.preferences); preferenceSources=data.sources;
    draftOrder=[...workspacePreferences.source_order]; $('noteOrderMode').value=workspacePreferences.note_order;
    $('collapseAfterSave').checked=workspacePreferences.collapse_after_save; $('compactLayout').checked=workspacePreferences.compact_layout;
    drawPreferenceOrder(); $('preferencesStatus').textContent='';
  } catch(error) {$('preferencesStatus').textContent=error.message;}
});
$('closePreferences').addEventListener('click',() => $('preferencesDialog').close());
$('noteOrderMode').addEventListener('change',drawPreferenceOrder);
$('resetPreferences').addEventListener('click',() => {
  $('noteOrderMode').value='size'; draftOrder=preferenceSources.map(source=>source.id);
  $('collapseAfterSave').checked=true; $('compactLayout').checked=false; drawPreferenceOrder();
  $('preferencesStatus').textContent='Defaults selected. Save Settings to apply.';
});
$('preferencesForm').addEventListener('submit',async event => {
  event.preventDefault();
  if (noteDirty || noteSaving || manualDirty || busy) {$('preferencesStatus').textContent='Save or cancel your edits and wait for collection to finish before changing settings.';return;}
  try {
    const value={note_order:$('noteOrderMode').value, source_order:draftOrder,collapse_after_save:$('collapseAfterSave').checked,compact_layout:$('compactLayout').checked};
    const data=await api('/api/preferences/save',value); applyWorkspacePreferences(data.preferences);
    $('preferencesStatus').textContent='Settings saved.';
    if (currentCase) {const reopened=await api('/api/open',{case_id:currentCase});render(reopened);}
  } catch(error) {$('preferencesStatus').textContent=error.message;}
});
api('/api/preferences',{}).then(data=>applyWorkspacePreferences(data.preferences)).catch(()=>{});
