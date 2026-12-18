"""Local browser interface. Run in the shell containing your provider API keys."""
import argparse
import json
import os
import secrets
import threading
import base64
import copy
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from osint.engine import run, now, collect, FAILURES
from osint.evidence import export, parse_manual, validate_screenshot
from osint.brief import summarize
from osint.outputs import evidence_csv, triage_notes
from osint.cases import ARTIFACTS, open_case, history, archive, event_ref, event_archive, event_workspace, screenshot_name
from osint.manual import template, report_link
from osint.indicators import eligible, identify, subtype
from osint.catalog import ACTIVE_SOURCES as REGISTRY
from osint import credentials, preferences
from osint.saved_findings import save_findings, updated_at

ASSETS = Path(__file__).parent / 'web'
from osint.catalog import LABELS, GROUPS, directory
from osint.workspace import collect_saved_source, refresh_summary


def inspect_indicator(value):
    if not isinstance(value, str) or len(value) > 8192:
        raise ValueError('Enter an indicator up to 8,192 characters')
    kind, normalized = identify(value)
    sources = []
    for name, source in REGISTRY.items():
        configured = bool(source.lookup and (not source.keys or credentials.status(name)['configured']))
        sources.append(dict(id=name, group=next(group for group, names in GROUPS.items() if name in names), label=LABELS[name], manual_label=LABELS[name], applicable=kind in source.kinds,
                            api=bool(source.lookup), manual=REGISTRY[name].manual, configured=configured,
                            fields=template(name, kind), link=report_link(name, kind, normalized) if kind in source.kinds else None,
                            key=source.keys[0] if source.keys else None))
    return dict(value=normalized, type=subtype(kind, normalized),
                public=eligible(kind, normalized), sources=sources)


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port, output, *, allow_test_fixtures=False):
        super().__init__(('127.0.0.1', port), Handler)
        self.token = secrets.token_urlsafe(32)
        self.output = Path(output)
        self.collection_lock = threading.Lock()
        self.latest_case = None
        self.allow_test_fixtures = allow_test_fixtures


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    def log_message(self, *_):
        pass

    def reply(self, code, content, mime='application/json'):
        if mime == 'application/json':
            content = json.dumps(content).encode()
        self.send_response(code)
        self.send_header('Content-Type', mime)
        self.send_header('Content-Length', str(len(content)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Security-Policy', "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        self.end_headers()
        self.wfile.write(content)

    def valid_host(self):
        return self.headers.get('Host') == f'127.0.0.1:{self.server.server_port}'

    def do_GET(self):
        if not self.valid_host():
            return self.reply(403, {'error': 'Open the local address printed by the server'})
        assets = {'/': ('index.html', 'text/html; charset=utf-8'),
                  '/app.js': ('app.js', 'text/javascript; charset=utf-8'),
                  '/provider_terms.js': ('provider_terms.js', 'text/javascript; charset=utf-8'),
                  '/source_directory.js': ('source_directory.js', 'text/javascript; charset=utf-8'),
                  '/style.css': ('style.css', 'text/css; charset=utf-8')}
        if self.path in assets:
            filename, mime = assets[self.path]
            content = (ASSETS / filename).read_bytes()
            content = content.replace(b'__SESSION_TOKEN__', self.server.token.encode())
            return self.reply(200, content, mime)
        return self.reply(404, {'error': 'Not found'})

    def do_POST(self):
        # Consume bounded bodies before rejecting authentication so Windows does
        # not reset the socket with unread request bytes and hide the response.
        try:
            length = int(self.headers.get('Content-Length', 0))
            if not 0 < length <= (22 * 1024**2 if self.path == '/api/manual' else 1024 * 1024 if self.path == '/api/case-notes/save' else 131072 if self.path == '/api/abuseipdb-preview' else 16384):
                return self.reply(413, {'error': 'Invalid request size'})
            raw = self.rfile.read(length)
        except (ValueError, OSError):
            return self.reply(400, {'error': 'Unable to read request'})
        if not self.valid_host() or not secrets.compare_digest(self.headers.get('X-Session-Token', ''), self.server.token):
            return self.reply(403, {'error': 'Reload this local page'})
        expected_origin = f'http://127.0.0.1:{self.server.server_port}'
        if self.headers.get('Origin', expected_origin) != expected_origin:
            return self.reply(403, {'error': 'Invalid origin'})
        try:
            body = json.loads(raw)
            if self.path in ('/api/preferences', '/api/preferences/save'):
                value = preferences.save(self.server.output, body) if self.path.endswith('/save') else preferences.load(self.server.output)
                return self.reply(200, dict(preferences=value, sources=directory()))
            if not isinstance(body, dict):
                raise ValueError('Expected a JSON object')
            if self.path == '/api/sources':
                return self.reply(200, {'sources': directory()})
            if self.path == '/api/collect-source':
                if not self.server.collection_lock.acquire(blocking=False):
                    return self.reply(409, {'error': 'A collection is already running'})
                try:
                    folder, report = collect_saved_source(self.server.output, body)
                    return self.reply(200, dict(report=report, folder=str(folder.resolve()), summary=summarize(report), triage_notes=triage_notes(report, preferences.load(self.server.output)), source_settings=inspect_indicator(report['indicator']['value'])['sources']))
                finally:
                    self.server.collection_lock.release()
            if self.path == '/api/abuseipdb-preview':
                from osint.abuseipdb_manual import parse_report
                kind, value = identify(body.get('indicator'))
                if kind != 'ip':
                    raise ValueError('AbuseIPDB requires an IP indicator')
                return self.reply(200, parse_report(body.get('text'), value))
            if self.path in ('/api/keys', '/api/keys/save', '/api/keys/remove'):
                if self.path != '/api/keys':
                    if not self.server.collection_lock.acquire(blocking=False):
                        return self.reply(409, {'error': 'Wait for collection to finish before changing keys.'})
                    try:
                        if self.path.endswith('/save'):
                            credentials.save(body.get('source'), body.get('key'))
                        else:
                            credentials.remove(body.get('source'))
                    finally:
                        self.server.collection_lock.release()
                return self.reply(200, dict(storage_supported=credentials.SUPPORTED, sources=[
                    dict(id=name, label=LABELS[name], **credentials.status(name))
                    for name, source in REGISTRY.items() if source.keys]))
            if self.path == '/api/history':
                return self.reply(200, history(self.server.output))
            if self.path == '/api/event':
                return self.reply(200, event_workspace(self.server.output, body.get('event_ref')))
            if self.path == '/api/case-notes':
                return self.reply(200, event_workspace(self.server.output, body.get('event_ref'))['triage_notes'].encode('utf-8'), 'text/plain; charset=utf-8')
            if self.path in ('/api/case-notes/save', '/api/case-notes/reset'):
                from osint.cases import event_collections, case_notes
                from osint.case_notes import save_note
                from osint.saved_findings import LOCK
                with LOCK:
                    reference = event_ref(body.get('event_ref'))
                    current, labels = event_collections(self.server.output, reference)
                    if not current: raise ValueError('Case is empty')
                    state = save_note(self.server.output, reference, case_notes(current, labels, preferences.load(self.server.output)), body.get('text'),
                                      body.get('note_token'), body.get('generated_digest'), self.path.endswith('/reset'))
                return self.reply(200, state)
            if self.path == '/api/event-bundle':
                return self.reply(200, event_archive(self.server.output, body.get('event_ref')), 'application/zip')
            if self.path == '/api/urlscan-result':
                if not self.server.collection_lock.acquire(blocking=False):
                    return self.reply(409, {'error': 'A collection is already running'})
                try:
                    folder, original, names = open_case(self.server.output, body.get('case_id'))
                    if body.get('expected_updated_at') is not None and body['expected_updated_at'] != updated_at(original):
                        raise ValueError('Findings changed. Reopen this indicator before saving.')
                    report = copy.deepcopy(original)
                    submission = (report['sources']['urlscan'].get('findings') or {}).get('submission')
                    if not submission:
                        raise ValueError('This collection has no submitted scan')
                    kind, value = identify(report['indicator']['value'])
                    row = collect('urlscan', kind, value, report['mode'], ['urlscan'], True, submission=submission)
                    if not row.get('findings'):
                        return self.reply(409, {'error': row.get('error') or 'Unable to retrieve result; saved submission retained'})
                    report['sources']['urlscan'] = row
                    refresh_summary(report)
                    report['sources']['urlscan']['result_checked_at'] = now()
                    report['reviewed_at'] = now()
                    images = [(record, validate_screenshot((folder / record['screenshot']).read_bytes())) for record in report['manual_evidence'] if record.get('screenshot')]
                    attachments = [(name, (folder / name).read_bytes()) for name in names if name.startswith('attachments/')]
                    destination = save_findings(report, original, self.server.output, images, attachments)
                    return self.reply(200, dict(report=report, folder=str(destination.resolve()), summary=summarize(report), triage_notes=triage_notes(report, preferences.load(self.server.output)), source_settings=inspect_indicator(value)['sources']))
                finally:
                    self.server.collection_lock.release()
            if self.path == '/api/remove-finding':
                folder, original, names = open_case(self.server.output, body.get('case_id'))
                if body.get('expected_updated_at') is not None and body['expected_updated_at'] != updated_at(original):
                    raise ValueError('Findings changed. Reopen this indicator before saving.')
                report = copy.deepcopy(original)
                source = body.get('source')
                if source not in REGISTRY: raise ValueError('Unknown source')
                index = body.get('manual_index')
                if index is not None:
                    if type(index) is not int or not 0 <= index < len(report['manual_evidence']): raise ValueError('Invalid manual entry')
                    if report['manual_evidence'][index]['source'] != source: raise ValueError('Source differs from entry')
                    report['manual_evidence'].pop(index)
                else:
                    report['sources'][source].update(status='disabled', findings=None, report_url=None, error=None, requests=0, cache_hit=False)
                    report.setdefault('collection_plan', {})['api_sources'] = [name for name in report.get('collection_plan', {}).get('api_sources', []) if name != source]
                if not any(m['source'] == source for m in report['manual_evidence']):
                    report.setdefault('collection_plan', {})['manual_sources'] = [name for name in report.get('collection_plan', {}).get('manual_sources', []) if name != source]
                report['reviewed_at'] = now()
                refresh_summary(report)
                images = [(item, validate_screenshot((folder / item['screenshot']).read_bytes())) for item in report['manual_evidence'] if item.get('screenshot')]
                retained = {artifact['file'] for item in report['manual_evidence'] for artifact in item.get('artifacts', [])}
                attachments = [(name, (folder / name).read_bytes()) for name in names if name in retained]
                destination = save_findings(report, original, self.server.output, images, attachments)
                return self.reply(200, dict(report=report, folder=str(destination.resolve()), summary=summarize(report), triage_notes=triage_notes(report, preferences.load(self.server.output)), source_settings=inspect_indicator(report['indicator']['value'])['sources']))
            if self.path == '/api/manual':
                folder, original, names = open_case(self.server.output, body.get('case_id'))
                if body.get('expected_updated_at') is not None and body['expected_updated_at'] != updated_at(original):
                    raise ValueError('Findings changed. Reopen this indicator before saving.')
                report = copy.deepcopy(original)
                record = parse_manual(json.dumps(body.get('record')).encode(), report['indicator']['value'], REGISTRY)
                edit_index = body.get('edit_index')
                if edit_index is not None:
                    if type(edit_index) is not int or not 0 <= edit_index < len(report['manual_evidence']): raise ValueError('Invalid manual entry')
                    previous = report['manual_evidence'][edit_index]
                    if previous['source'] != record['source']: raise ValueError('Cannot change the source of an existing entry')
                    for key in ('screenshot','attachment','artifacts'):
                        if key in previous: record[key] = copy.deepcopy(previous[key])
                    report['manual_evidence'][edit_index] = record
                images = []
                attachments = [(name, (folder / name).read_bytes()) for name in names if name.startswith('attachments/')]
                for previous in report['manual_evidence']:
                    if previous.get('screenshot'):
                        if previous['screenshot'] not in names:
                            raise ValueError('Missing previous screenshot')
                        images.append((previous, validate_screenshot((folder / previous['screenshot']).read_bytes())))
                if body.get('png'):
                    images = [(item,data) for item,data in images if item is not record]
                    acquisition = body.get('acquisition', 'file')
                    if acquisition not in ('file', 'clipboard', 'drop'):
                        raise ValueError('Invalid attachment method')
                    record['attachment'] = dict(acquisition=acquisition, captured_at=None, attached_at=record['imported_at'])
                    images.append((record, validate_screenshot(base64.b64decode(body['png'], validate=True))))
                if body.get('artifact'):
                    artifact = body['artifact']
                    name = artifact['name']
                    if not isinstance(name, str) or len(name) > 180 or '/' in name or '\\' in name:
                        raise ValueError('Invalid artifact filename')
                    suffix = Path(name).suffix.lower()
                    if suffix not in ('.pdf', '.txt', '.json', '.csv', '.log'):
                        raise ValueError('Attach PDF, TXT, JSON, CSV or LOG files')
                    payload = base64.b64decode(artifact['data'], validate=True)
                    if not payload or len(payload) > 5 * 1024**2:
                        raise ValueError('Artifact must be between 1 byte and 5 MiB')
                    digest = hashlib.sha256(payload).hexdigest()
                    path = 'attachments/' + digest + suffix
                    record['artifacts'] = [dict(file=path, original_name=name, sha256=digest, attached_at=now())]
                    attachments.append((path, payload))
                if edit_index is None: report['manual_evidence'].append(record)
                report['reviewed_at'] = now()
                destination = save_findings(report, original, self.server.output, images, attachments)
                return self.reply(200, dict(report=report, folder=str(destination.resolve()), summary=summarize(report), triage_notes=triage_notes(report, preferences.load(self.server.output)), source_settings=inspect_indicator(report['indicator']['value'])['sources']))
            if self.path in ('/api/open', '/api/download', '/api/screenshot'):
                try:
                    folder, report, names = open_case(self.server.output, body.get('case_id'))
                except (OSError, ValueError, KeyError, TypeError):
                    return self.reply(409, {'error': 'Case unavailable or integrity verification failed'})
                if self.path == '/api/open':
                    return self.reply(200, dict(report=report, folder=str(folder.resolve()), summary=summarize(report), triage_notes=(folder / 'triage_notes.txt').read_text(encoding='utf-8') if 'triage_notes.txt' in names else triage_notes(report, preferences.load(self.server.output)), source_settings=inspect_indicator(report['indicator']['value'])['sources']))
                if self.path == '/api/screenshot':
                    name = body.get('name')
                    if not isinstance(name, str) or name not in names or not screenshot_name(name):
                        raise ValueError('Screenshot is not in this case')
                    return self.reply(200, validate_screenshot((folder / name).read_bytes()), 'image/png')
                name = body.get('name')
                if name == 'evidence.zip':
                    return self.reply(200, archive(folder, names), 'application/zip')
                if name not in ARTIFACTS and not (isinstance(name, str) and name in names and name.startswith('attachments/')):
                    raise ValueError('Unknown artifact')
                if name not in names and name in ('evidence.csv', 'triage_notes.txt', 'evidence_summary.json'):
                    generated = {'evidence.csv': lambda: evidence_csv([report]), 'triage_notes.txt': lambda: triage_notes(report, preferences.load(self.server.output)), 'evidence_summary.json': lambda: json.dumps(summarize(report), indent=2)}
                    return self.reply(200, generated[name]().encode('utf-8'), 'application/octet-stream')
                if name != 'manifest.json' and name not in names:
                    return self.reply(404, {'error': 'This older case does not contain the requested artifact'})
                return self.reply(200, (folder / name).read_bytes(), 'application/octet-stream')
            details = inspect_indicator(body.get('indicator'))
            if self.path == '/api/identify':
                return self.reply(200, details)
            if self.path != '/api/collect':
                return self.reply(404, {'error': 'Not found'})
            mode = body.get('mode', 'live')
            if mode != 'live' and not self.server.allow_test_fixtures:
                raise ValueError('Demo mode has been removed; choose API or manual sources')
            selected = body.get('sources')
            manual = body.get('manual_sources', [])
            if mode not in ('mock', 'live') or not isinstance(selected, list) or not isinstance(manual, list) or not (selected or manual):
                raise ValueError('Choose a mode and at least one source')
            if any(not isinstance(name, str) or name not in REGISTRY for name in selected + manual):
                raise ValueError('Unknown source')
            if any(REGISTRY[name].lookup is None for name in selected):
                raise ValueError('Choose manual entry for sources without an API integration')
            if any(not REGISTRY[name].manual for name in manual):
                raise ValueError('API Void supports API collection only; choose URL Void for manual entry')
            kind = identify(details['value'])[0]
            if any(kind not in REGISTRY[name].kinds for name in selected + manual):
                raise ValueError('Source does not support this indicator')
            reference = event_ref(body['event_ref']) if 'event_ref' in body else None
            if mode == 'live' and selected and not details['public']:
                raise ValueError('Live collection is unavailable for reserved or non-public indicators')
            if not self.server.collection_lock.acquire(blocking=False):
                return self.reply(409, {'error': 'A collection is already running'})
            try:
                from osint.urlscan_scan import options
                scan_options = options(body.get('urlscan_options'), kind, api='urlscan' in selected and mode == 'live') if 'urlscan' in selected + manual else {}
                report = run(details['value'], mode, selected, urlscan_options=scan_options)
                if reference:
                    report['event_ref'] = reference
                report['collection_plan'] = dict(api_sources=selected, manual_sources=manual, urlscan_options=scan_options)
                if not selected:
                    report['collection']['overall_status'] = 'manual_pending'
                folder = export(report, self.server.output)
                self.server.latest_case = folder
                return self.reply(200, dict(report=report, folder=str(folder.resolve()), summary=summarize(report), triage_notes=triage_notes(report, preferences.load(self.server.output)), source_settings=inspect_indicator(report['indicator']['value'])['sources']))
            finally:
                self.server.collection_lock.release()
        except ValueError as exc:
            self.reply(400, {'error': str(exc)[:300]})
        except (TypeError, KeyError, AttributeError):
            self.reply(400, {'error': 'Check the indicator, mode and source selection'})
        except OSError:
            self.reply(500, {'error': 'Unable to save or read evidence. Check the output folder permissions.'})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--open-browser', action='store_true', help='Open the local workspace in your default browser')
    parser.add_argument('--output', default=str(Path(__file__).parent / 'investigations'))
    args = parser.parse_args()
    with Server(args.port, args.output) as server:
        print(f'Open http://127.0.0.1:{server.server_port} in your browser. Press Ctrl+C to stop.', flush=True)
        if args.open_browser:
            import webbrowser
            webbrowser.open(f'http://127.0.0.1:{server.server_port}')
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == '__main__':
    main()
