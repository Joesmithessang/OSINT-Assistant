"""Command-line entry point for SOC OSINT evidence collection."""
import argparse
import json

from osint.engine import run
from osint.evidence import export, load_cache, load_manual, read_screenshot
from osint.indicators import identify
from osint.catalog import ACTIVE_SOURCES as REGISTRY
from osint.cases import event_ref

SOURCES = list(REGISTRY)


def main():
    parser = argparse.ArgumentParser(description='Collect selected OSINT sources into a case. API requests are live.')
    parser.add_argument('indicator', nargs='?')
    parser.add_argument('--live', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--sources', help='Comma-separated source IDs. Only the named providers are queried.')
    parser.add_argument('--out', '--output', default='investigations')
    parser.add_argument('--case', dest='event_ref', help='SOC case/event ID, e.g. CASE-12345')
    parser.add_argument('--manual-sources', help='Comma-separated sources for analyst entry; does not call their APIs')
    parser.add_argument('--manual', action='append', default=[], metavar='JSON', help='Attach a permitted analyst observation')
    parser.add_argument('--verbose', action='store_true')
    parser.add_argument('--result-json', action='store_true', help='Print one JSON result with case status and artifact paths')
    parser.add_argument('--fail-on-incomplete', action='store_true', help='Exit 3 if live collection is partial or unavailable')
    parser.add_argument('--manual-screenshot', nargs=2, action='append', default=[], metavar=('JSON','PNG'),
                        help='Import an authorized PNG with its manual observation record')
    parser.add_argument('--cache-from', help='Reuse matching live evidence less than 15 minutes old')
    parser.add_argument('--urlscan-visibility', choices=('public','unlisted','private'), help='Required for API scan submission')
    parser.add_argument('--list-sources', action='store_true')
    args = parser.parse_args()
    if args.result_json and (args.verbose or args.list_sources):
        parser.error('--result-json cannot be combined with --verbose or --list-sources')
    if args.list_sources:
        for name, source in REGISTRY.items():
            print(name, ','.join(source.kinds), 'API' if source.lookup else source.fallback)
        return
    if not args.indicator:
        parser.error('An indicator is required')
    manual_sources = [s.strip() for s in args.manual_sources.split(',')] if args.manual_sources else []
    selected = [s.strip() for s in args.sources.split(',') if s.strip()] if args.sources is not None else ([] if manual_sources else None)
    try:
        if not args.event_ref: raise ValueError('Provide --case with your case/event ID')
        if selected is None: raise ValueError('Choose --sources and/or --manual-sources explicitly')
        reference = event_ref(args.event_ref)
        if selected is not None and set(selected).difference(SOURCES):
            raise ValueError('Unknown source')
        if set(manual_sources).difference(SOURCES):
            raise ValueError('Unknown manual source')
        if any(REGISTRY[source].lookup is None for source in selected): raise ValueError('Use --manual-sources for providers without an API integration')
        if any(not REGISTRY[source].manual for source in manual_sources): raise ValueError('This source supports API collection only')
        kind = identify(args.indicator)[0]
        if any(kind not in REGISTRY[source].kinds for source in manual_sources):
            raise ValueError('Manual source does not support this indicator')
        allowed_manual = set(selected if selected is not None else SOURCES) | set(manual_sources)
        manual = [load_manual(p, args.indicator, allowed_manual) for p in args.manual]
        images = []
        for metadata, path in args.manual_screenshot:
            record = load_manual(metadata, args.indicator, allowed_manual)
            images.append((record, read_screenshot(path)))
            manual.append(record)
        cache = load_cache(args.cache_from, args.indicator) if args.cache_from else None
        scan_options = dict(action='scan', visibility=args.urlscan_visibility)
        report = run(args.indicator, 'live', selected, cache, urlscan_options=scan_options)
        report['manual_evidence'] = manual
        report['collection_plan'] = dict(api_sources=selected if selected is not None else list(SOURCES), manual_sources=manual_sources, urlscan_options=scan_options)
        if selected == []:
            report['collection']['overall_status'] = 'manual_pending'
        if reference:
            report['event_ref'] = reference
        folder = export(report, args.out, images)
    except (KeyError, TypeError, AttributeError):
        parser.error('Malformed evidence package or manual record')
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    if args.result_json:
        print(json.dumps(dict(case_id=report['case_id'], mode=report['mode'],
                              overall_status=report['collection']['overall_status'], summary=report['summary'],
                              artifacts={name: str((folder / name).resolve()) for name in ('evidence.json', 'osint_report.txt', 'manifest.json', 'evidence_summary.json', 'evidence.csv', 'triage_notes.txt')})))
        return 3 if args.fail_on_incomplete and selected and report['collection']['overall_status'] != 'complete' else 0
    print(f"{report['mode'].upper()} | {folder.resolve()}")
    if args.verbose:
        for name, item in report['sources'].items():
            print(name, item['status'], item['requests'], 'requests,', item['duration_ms'], 'ms')
    return 3 if args.fail_on_incomplete and selected and report['collection']['overall_status'] != 'complete' else 0


if __name__ == '__main__':
    raise SystemExit(main())
