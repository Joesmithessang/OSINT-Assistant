"""Extract lookup inputs from saved test records without altering those records.

Related domains/IPs inside provider results are deliberately excluded: these are
findings, not necessarily indicators the analyst actually investigated.
Output is private local data and excluded from Git/source releases.
"""
import argparse
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from osint.indicators import identify, subtype


def extract(roots, output):
    entries, skipped, files = {}, [], 0
    for root in roots:
        root = Path(root).resolve()
        if not root.exists(): continue
        paths = []
        for folder, directories, filenames in os.walk(root, onerror=lambda error: skipped.append(str(error.filename)), followlinks=False):
            directories[:] = [name for name in directories if not (Path(folder) / name).is_symlink()]
            paths.extend(Path(folder) / name for name in filenames if name.endswith('.json'))
        for path in sorted(paths):
            if path.is_symlink() or not path.resolve().is_relative_to(root): continue
            try:
                if path.stat().st_size > 32 * 1024**2: continue
                report = json.loads(path.read_text(encoding='utf-8-sig'))
                if not isinstance(report, dict) or 'indicator' not in report: continue
                raw = report['indicator']
                value = raw.get('value') if isinstance(raw, dict) else raw
                if not isinstance(value, str): continue
                kind, value = identify(value)
                key = (subtype(kind, value), value)
                entry = entries.setdefault(key, dict(type=key[0], indicator=value, cases=set(), collections=set(), modes=set()))
                if report.get('event_ref'): entry['cases'].add(str(report['event_ref']))
                if report.get('case_id'): entry['collections'].add(str(report['case_id']))
                if report.get('mode'): entry['modes'].add(str(report['mode']))
                files += 1
            except (OSError, UnicodeError, ValueError, TypeError):
                skipped.append(str(path))
    records = [{key: sorted(value) if isinstance(value, set) else value for key, value in row.items()}
               for _, row in sorted(entries.items())]
    output = Path(output); output.mkdir(parents=True, exist_ok=True)
    (output / 'test-iocs.json').write_text(json.dumps(dict(scope='Saved lookup inputs; excludes related provider findings',
        records_read=files, indicators=records, unreadable_or_invalid_files=skipped), indent=2), encoding='utf-8')
    (output / 'test-iocs.txt').write_text('\n'.join(row['indicator'] for row in records) + '\n', encoding='utf-8')
    print(f'{len(records)} unique indicators from {files} records; {len(skipped)} unreadable/invalid files. Saved to {output.resolve()}')
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', action='append', type=Path, help='Saved-record folder; repeat for archived records')
    parser.add_argument('--output', type=Path, default=ROOT / 'local-data' / 'test-iocs')
    args = parser.parse_args()
    extract(args.root or [ROOT / 'investigations', ROOT / 'archive'], args.output)


if __name__ == '__main__': main()
