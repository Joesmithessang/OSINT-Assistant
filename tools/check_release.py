"""Test an extracted standard release without site packages or setup."""
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile
import queue
import re
import threading
from http.client import HTTPConnection

ROOT = Path(__file__).resolve().parents[1]


def main():
    with tempfile.TemporaryDirectory(prefix='OSINT release check ') as temporary:
        with zipfile.ZipFile(ROOT / 'dist' / 'osint-assistant.zip') as archive:
            archive.extractall(temporary)
        app = Path(temporary) / 'osint-assistant'
        # A stale, unusable venv must never be executed by the standard distribution.
        stale = app / '.venv' / ('Scripts/python.exe' if sys.platform == 'win32' else 'bin/python')
        stale.parent.mkdir(parents=True)
        stale.write_bytes(b'not executable')
        for args in (['doctor'], ['collect', 'iana.org', '--case', 'RELEASE-CHECK', '--manual-sources', 'bluecoat', '--result-json']):
            subprocess.run([sys.executable, '-B', '-S', str(app / 'bootstrap.py'), *args], cwd=temporary, check=True)
        server = subprocess.Popen([sys.executable, '-B', '-S', str(app / 'bootstrap.py'), 'web', '--port', '0'],
                                  cwd=temporary, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            lines = queue.Queue()
            threading.Thread(target=lambda: lines.put(server.stdout.readline()), daemon=True).start()
            ready = lines.get(timeout=20)
            match = re.search(r'127\.0\.0\.1:(\d+)', ready)
            if not match:
                raise RuntimeError('Workspace failed to start: ' + ready)
            connection = HTTPConnection('127.0.0.1', int(match.group(1)), timeout=5)
            connection.request('GET', '/')
            response = connection.getresponse()
            assert response.status == 200 and b'OSINT' in response.read()
            connection.close()
        finally:
            server.terminate()
            server.wait(timeout=10)
            server.stdout.close()
        code = ('import bootstrap, unittest; bootstrap.bundled_libraries(); '
                'result=unittest.TextTestRunner(verbosity=1).run(unittest.defaultTestLoader.discover("tests")); '
                'raise SystemExit(not result.wasSuccessful())')
        subprocess.run([sys.executable, '-B', '-S', '-c', code], cwd=app, check=True)
        print('Release passed: bundled libraries, stale venv ignored, no site packages or setup.')


if __name__ == '__main__':
    main()
