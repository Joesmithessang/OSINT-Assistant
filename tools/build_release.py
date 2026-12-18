"""Build the standard application ZIP with ready-to-import pure Python libraries."""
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
    destination = ROOT / 'dist' / 'osint-assistant.zip'
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='osint-release-') as temporary:
        stage = Path(temporary)
        wheels, vendor = stage / 'wheels', stage / 'vendor'
        subprocess.run([
            sys.executable, '-m', 'pip', '--isolated', '--disable-pip-version-check',
            'download', '--index-url', 'https://pypi.org/simple', '--require-hashes',
            '--only-binary=:all:', '--platform', 'any', '--implementation', 'py', '--abi', 'none',
            '--python-version', '3.10', '--dest', str(wheels), '-r', str(ROOT / 'requirements-bundle.txt'),
        ], check=True)
        packages = sorted(wheels.glob('*.whl'))
        if not packages or any(not p.name.endswith('-none-any.whl') for p in packages):
            raise ValueError('Release requires pure Python universal wheels')
        subprocess.run([
            sys.executable, '-m', 'pip', '--isolated', '--disable-pip-version-check',
            'install', '--no-index', '--no-deps', '--no-compile', '--ignore-installed',
            '--target', str(vendor), *map(str, packages),
        ], check=True)
        # Keep package metadata and licenses; omit unused console executables and build paths.
        files = [p for p in vendor.rglob('*') if p.is_file()
                 and not any(part in ('bin', 'Scripts', '__pycache__') for part in p.relative_to(vendor).parts)
                 and p.name not in ('direct_url.json', 'RECORD')]
        if any(p.suffix.lower() in ('.exe', '.dll', '.pyd', '.so') for p in files):
            raise ValueError('Native executable unexpectedly present in bundled libraries')
        manifest = dict(built_at=datetime.now(timezone.utc).isoformat(), python='3.10+',
                        wheels=[dict(filename=p.name, sha256=hashlib.sha256(p.read_bytes()).hexdigest()) for p in packages],
                        files={'vendor/' + p.relative_to(vendor).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in files})
        staged = build(stage / 'bundle.zip')
        with zipfile.ZipFile(staged, 'a', zipfile.ZIP_DEFLATED) as archive:
            for path in files:
                archive.write(path, 'osint-assistant/vendor/' + path.relative_to(vendor).as_posix())
            archive.writestr('osint-assistant/bundled-libraries.json', json.dumps(manifest, indent=2) + '\n')
            archive.writestr('osint-assistant/START-HERE.txt',
                'OSINT Assistant\r\n\r\n'
                '1. Extract the entire ZIP into a writable local folder.\r\n'
                '2. With Python 3.10 or newer installed, open a terminal in that folder.\r\n'
                '3. Run: python bootstrap.py web\r\n'
                '4. Open http://127.0.0.1:8765 in your browser.\r\n\r\n'
                'Optional: python bootstrap.py web --open-browser (or Start.cmd on Windows).\r\n'
                'No setup, pip install or virtual environment is required. Libraries are included.\r\n'
                'Keep the terminal open. Press Ctrl+C to stop. Cases are in investigations/.\r\n'
                'See docs/installation.md and docs/OSINT-Assistant-Analyst-Guide.docx.\r\n'
                'Live provider requests require permitted internet access and applicable API keys.\r\n'
                'Third-party licenses are retained under vendor in package metadata folders.\r\n')
        destination.write_bytes(staged.read_bytes())
    digest = hashlib.sha256(destination.read_bytes()).hexdigest()
    destination.with_suffix('.zip.sha256').write_text(f'{digest}  {destination.name}\n', encoding='ascii')
    print(destination)
    print('SHA256:', digest)


if __name__ == '__main__':
    main()
