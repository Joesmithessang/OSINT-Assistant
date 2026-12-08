"""Portable launcher for standalone use and SOC runbook integration."""
import argparse
from pathlib import Path
import subprocess
import sys
import venv

ROOT = Path(__file__).resolve().parent


def environment_python():
    folder = ROOT / '.venv'
    return folder / ('Scripts/python.exe' if sys.platform == 'win32' else 'bin/python')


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
            if forwarded:
                parser.error('setup accepts no additional arguments')
            if not interpreter.exists():
                print('Creating a local Python environment...', flush=True)
                venv.EnvBuilder(with_pip=True).create(ROOT / '.venv')
            return subprocess.run([str(interpreter), '-m', 'pip', 'install', '-r', str(ROOT / 'requirements.txt')]).returncode
        if not interpreter.exists():
            parser.error('Run bootstrap.py setup from this copy of the assistant first')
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
