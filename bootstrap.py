"""Launch the local workspace with installed Python and bundled libraries."""
import argparse
import hashlib
import importlib
import json
from pathlib import Path
import subprocess
import sys
import venv

ROOT = Path(__file__).resolve().parent


def environment_python():
    folder = ROOT / '.venv'
    return folder / ('Scripts/python.exe' if sys.platform == 'win32' else 'bin/python')


def bundled_libraries():
    """Validate the release before importing its ready-to-use pure Python libraries."""
    manifest_path = ROOT / 'bundled-libraries.json'
    if not manifest_path.exists() and not (ROOT / 'vendor').exists():
        return False
    try:
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
        files = manifest['files']
        if not isinstance(files, dict) or not files:
            raise ValueError('Empty dependency manifest')
        for name, digest in files.items():
            path = ROOT / name
            if not name.startswith('vendor/') or '\\' in name or '..' in Path(name).parts:
                raise ValueError('Invalid dependency path')
            if path.is_symlink() or not path.resolve().is_relative_to((ROOT / 'vendor').resolve()):
                raise ValueError('Dependency outside bundle')
            if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                raise ValueError('Dependency checksum mismatch')
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ValueError('Bundled libraries are missing or damaged. Extract a fresh complete application ZIP. No setup or download is attempted.') from exc
    sys.path.insert(0, str(ROOT / 'vendor'))
    return True


def launch(action, forwarded):
    """Stay inside the Python process chosen by the analyst; no venv executable."""
    module = {'web': 'web_app', 'collect': 'osint_assistant', 'doctor': 'osint.doctor'}[action]
    previous = sys.argv
    try:
        sys.argv = [module, *forwarded]
        return importlib.import_module(module).main() or 0
    finally:
        sys.argv = previous


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('action', choices=('setup', 'web', 'collect', 'doctor', 'package'),
                        help='Launch the workspace or collector; setup is for source development only')
    if len(sys.argv) > 2 and sys.argv[1] in ('web', 'collect'):
        args, forwarded = parser.parse_args([sys.argv[1]]), sys.argv[2:]
    else:
        args, forwarded = parser.parse_known_args()
    if sys.version_info < (3, 10):
        parser.error('Python 3.10 or newer is required')
    try:
        if args.action == 'package':
            if forwarded:
                parser.error('package accepts no additional arguments')
            from package_release import build
            print(build())
            return 0
        bundled = bundled_libraries()
        if args.action == 'setup':
            if forwarded:
                parser.error('setup accepts no additional arguments; application releases need no setup')
            if bundled:
                print('No setup needed. Run python bootstrap.py web.')
                return 0
            interpreter = environment_python()
            if not interpreter.exists():
                print('Creating a development environment...', flush=True)
                venv.EnvBuilder(with_pip=True).create(ROOT / '.venv')
            return subprocess.run([str(interpreter), '-m', 'pip', 'install', '-r', str(ROOT / 'requirements.txt')]).returncode
        if args.action == 'doctor' and forwarded:
            parser.error('doctor accepts no additional arguments')
        if args.action == 'collect' and not any(arg in ('--out', '--output') or arg.startswith(('--out=', '--output=')) for arg in forwarded):
            forwarded += ['--output', str(ROOT / 'investigations')]
        if not bundled and environment_python().exists() and Path(sys.executable).resolve() != environment_python().resolve():
            # Contributor checkouts can still use their separately installed environment.
            return subprocess.run([str(environment_python()), str(ROOT / 'bootstrap.py'), args.action, *forwarded]).returncode
        sys.path.insert(0, str(ROOT))
        return launch(args.action, forwarded)
    except ModuleNotFoundError as exc:
        print(f'Missing library: {exc.name}. Download the complete application ZIP from GitHub Releases. Source contributors can run python bootstrap.py setup.', file=sys.stderr)
        return 1
    except PermissionError:
        print('Access denied. Check folder access and workplace Python execution policy. If Windows blocked Python before this message, contact IT with the blocked executable path. Setup cannot remove an execution-policy block.', file=sys.stderr)
        return 1
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except OSError as exc:
        print(f'Unable to start the workspace: {exc}. Check folder access and whether the selected port is already in use.', file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == '__main__':
    raise SystemExit(main())
