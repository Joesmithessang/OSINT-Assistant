"""Portable launcher for standalone use and SOC runbook integration."""
import argparse
from pathlib import Path
import subprocess
import sys
import venv
import hashlib
import json

ROOT = Path(__file__).resolve().parent


def environment_python():
    folder = ROOT / '.venv'
    return folder / ('Scripts/python.exe' if sys.platform == 'win32' else 'bin/python')


def offline_requirements():
    """Check bundled wheel integrity before pip installs from local files only."""
    manifest = json.loads((ROOT / 'wheelhouse' / 'manifest.json').read_text(encoding='utf-8'))
    wheels = manifest['wheels']
    if not isinstance(wheels, list) or not wheels:
        raise ValueError('No bundled dependencies')
    lines = []
    for wheel in wheels:
        name = wheel['filename']
        if Path(name).name != name or '/' in name or '\\' in name or not name.endswith('.whl'):
            raise ValueError('Invalid wheel filename')
        path = ROOT / 'wheelhouse' / name
        if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != wheel['sha256']:
            raise ValueError('Dependency checksum mismatch')
        # File URLs are generated locally, never accepted from the manifest.
        lines.append(f'{path.resolve().as_uri()} --hash=sha256:{wheel["sha256"]}')
    lock = ROOT / '.venv' / 'offline-requirements.txt'
    lock.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    return lock


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    if len(sys.argv) > 2 and sys.argv[1] in ('web', 'collect'):
        action, forwarded = sys.argv[1], sys.argv[2:]
    else:
        action, forwarded = None, []
    parser.add_argument('action', choices=('setup', 'web', 'collect', 'doctor', 'package'),
                        help='Create/update the environment, open the web server, or run the collector')
    if action is None:
        args, forwarded = parser.parse_known_args()
    else:
        args = parser.parse_args([action])
    if sys.version_info < (3, 10):
        parser.error('Python 3.10 or newer is required')
    interpreter = environment_python()
    try:
        if args.action == 'package':
            if forwarded:
                parser.error('package accepts no additional arguments')
            from package_release import build
            print(build())
            return 0
        if args.action == 'setup':
            if forwarded not in ([], ['--offline']):
                parser.error('setup accepts only --offline')
            offline = '--offline' in forwarded or (ROOT / 'wheelhouse').exists()
            if offline and not (ROOT / 'wheelhouse' / 'manifest.json').is_file():
                parser.error('Offline dependencies are missing. Extract the complete offline ZIP first.')
            if not interpreter.exists():
                print('Creating a local Python environment...', flush=True)
                venv.EnvBuilder(with_pip=True).create(ROOT / '.venv')
            if offline:
                try:
                    lock = offline_requirements()
                except (OSError, ValueError, KeyError, TypeError):
                    print('Offline bundle is incomplete or damaged. Extract a fresh copy; nothing was downloaded.', file=sys.stderr)
                    return 1
                print('Installing bundled dependencies. No package index will be contacted.', flush=True)
                command = [str(interpreter), '-m', 'pip', '--isolated', '--disable-pip-version-check',
                           'install', '--no-index', '--no-cache-dir', '--no-deps', '--require-hashes', '-r', str(lock)]
            else:
                command = [str(interpreter), '-m', 'pip', 'install', '-r', str(ROOT / 'requirements.txt')]
            result = subprocess.run(command)
            if result.returncode:
                print('Setup did not finish. If package downloads are blocked, use the offline bundle. See docs/offline_installation.md.', file=sys.stderr)
                return result.returncode
            return subprocess.run([str(interpreter), '-m', 'pip', '--disable-pip-version-check', 'check']).returncode
        if not interpreter.exists():
            parser.error('Run bootstrap.py setup from this copy of the assistant first')
        if '--help' not in forwarded and '-h' not in forwarded:
            check = subprocess.run([str(interpreter), '-c', 'import requests, tldextract'], capture_output=True)
            if check.returncode:
                print('Setup is incomplete. Run Setup.cmd or python bootstrap.py setup from this folder.', file=sys.stderr)
                return 1
        if args.action == 'doctor':
            if forwarded:
                parser.error('doctor accepts no additional arguments')
            return subprocess.run([str(interpreter), '-m', 'osint.doctor'], cwd=ROOT).returncode
        if args.action == 'collect':
            if not any(arg in ('--out', '--output') or arg.startswith(('--out=', '--output=')) for arg in forwarded):
                forwarded += ['--output', str(ROOT / 'investigations')]
            script = ROOT / 'osint_assistant.py'
        else:
            script = ROOT / 'web_app.py'
        return subprocess.run([str(interpreter), str(script), *forwarded]).returncode
    except OSError:
        print('Unable to create or launch the local environment. Check Python and folder permissions.', file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == '__main__':
    raise SystemExit(main())
