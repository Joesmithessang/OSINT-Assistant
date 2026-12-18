"""Build a distributable with universal wheels on an internet-connected build machine.

Downloads occur here, never during offline setup. Resolve for Python 3.10 (the
application minimum), and retain dependency licenses inside their original wheels.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from package_release import build


def main():
    destination = ROOT / 'dist' / 'osint-assistant-offline.zip'
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='osint-offline-build-') as temporary:
        wheels = Path(temporary) / 'wheelhouse'
        wheels.mkdir()
        subprocess.run([
            sys.executable, '-m', 'pip', '--isolated', '--disable-pip-version-check',
            'download', '--index-url', 'https://pypi.org/simple', '--only-binary=:all:',
            '--platform', 'any', '--implementation', 'py', '--abi', 'none',
            '--python-version', '3.10', '--dest', str(wheels), '-r', str(ROOT / 'requirements.txt'),
        ], check=True)
        entries = []
        for path in sorted(wheels.glob('*.whl')):
            entries.append(dict(filename=path.name, sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
        if not entries:
            raise RuntimeError('No dependency wheels were downloaded')
        manifest = dict(built_at=datetime.now(timezone.utc).isoformat(),
                        target='Python 3.10+; pure Python wheels',
                        package_index='https://pypi.org/simple', wheels=entries)
        # Build atomically so a failed download never replaces a working release.
        staged = build(Path(temporary) / 'bundle.zip')
        with zipfile.ZipFile(staged, 'a', zipfile.ZIP_DEFLATED) as archive:
            for entry in entries:
                archive.write(wheels / entry['filename'], 'osint-assistant/wheelhouse/' + entry['filename'])
            archive.writestr('osint-assistant/wheelhouse/manifest.json', json.dumps(manifest, indent=2) + '\n')
            archive.writestr('osint-assistant/START-HERE.txt',
                'OSINT Assistant - Offline Setup\r\n\r\n'
                '1. Extract the entire ZIP into a writable local folder.\r\n'
                '2. Python 3.10 or newer must already be installed (work laptop: 3.11).\r\n'
                '3. Double-click Setup.cmd once. No package downloads are needed.\r\n'
                '4. Double-click Start.cmd. Keep its window open while working.\r\n'
                '5. Use Manual sources first; add API keys for permitted live lookups.\r\n\r\n'
                'Keep investigations/: it contains your cases and settings.\r\n'
                'Read docs/offline_installation.md for support and API network requirements.\r\n'
                'Dependency licenses remain inside the bundled wheels and installed metadata.\r\n')
        destination.write_bytes(staged.read_bytes())
    digest = hashlib.sha256(destination.read_bytes()).hexdigest()
    destination.with_suffix('.zip.sha256').write_text(f'{digest}  {destination.name}\n', encoding='ascii')
    print(destination)
    print('SHA256:', digest)


if __name__ == '__main__':
    main()
