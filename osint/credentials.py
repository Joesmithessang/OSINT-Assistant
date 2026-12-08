"""Provider secrets in the current Windows user's Credential Manager.

Saved keys take precedence over environment variables. No secret is returned by
status endpoints or written to project files. Other platforms use environment keys.
"""
import ctypes
from ctypes import wintypes
import os

PREFIX = 'SOCOSINTAssistant/api/'
SUPPORTED = os.name == 'nt'

class CredentialError(ValueError):
    pass

class Credential(ctypes.Structure):
    _fields_ = [('Flags', wintypes.DWORD), ('Type', wintypes.DWORD),
                ('TargetName', wintypes.LPWSTR), ('Comment', wintypes.LPWSTR),
                ('LastWritten', wintypes.FILETIME), ('CredentialBlobSize', wintypes.DWORD),
                ('CredentialBlob', ctypes.POINTER(ctypes.c_ubyte)),
                ('Persist', wintypes.DWORD), ('AttributeCount', wintypes.DWORD),
                ('Attributes', ctypes.c_void_p), ('TargetAlias', wintypes.LPWSTR),
                ('UserName', wintypes.LPWSTR)]

def _api():
    if not SUPPORTED:
        raise CredentialError('Key storage in the UI requires Windows. Use environment variables on this system.')
    dll = ctypes.WinDLL('Advapi32.dll', use_last_error=True)
    ptr = ctypes.POINTER(Credential)
    dll.CredReadW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ptr)]
    dll.CredReadW.restype = wintypes.BOOL
    dll.CredWriteW.argtypes = [ptr, wintypes.DWORD]
    dll.CredWriteW.restype = wintypes.BOOL
    dll.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
    dll.CredDeleteW.restype = wintypes.BOOL
    dll.CredFree.argtypes = [ctypes.c_void_p]
    dll.CredFree.restype = None
    return dll

def _read(target):
    if not SUPPORTED:
        return None
    api = _api(); ptr = ctypes.POINTER(Credential)()
    if not api.CredReadW(target, 1, 0, ctypes.byref(ptr)):
        if ctypes.get_last_error() == 1168:
            return None
        raise CredentialError('Unable to read Windows Credential Manager for this user.')
    try:
        return ctypes.string_at(ptr.contents.CredentialBlob, ptr.contents.CredentialBlobSize).decode('utf-8')
    finally:
        api.CredFree(ptr)

def _write(target, value):
    api = _api(); encoded = value.encode('utf-8')
    blob = (ctypes.c_ubyte * len(encoded)).from_buffer_copy(encoded)
    credential = Credential(Type=1, TargetName=target, UserName='SOC OSINT Assistant',
                            CredentialBlobSize=len(encoded), CredentialBlob=blob, Persist=2)
    try:
        if not api.CredWriteW(ctypes.byref(credential), 0):
            raise CredentialError('Windows Credential Manager is unavailable in this logon session. Start the server from your normal Windows account.' if ctypes.get_last_error() == 1312 else 'Unable to save the key in Windows Credential Manager.')
    finally:
        ctypes.memset(blob, 0, len(encoded))

def _delete(target):
    api = _api()
    if not api.CredDeleteW(target, 1, 0) and ctypes.get_last_error() != 1168:
        raise CredentialError('Unable to remove the saved key from Windows Credential Manager.')

def _source(name):
    from .providers import REGISTRY
    if not isinstance(name, str) or name not in REGISTRY or not REGISTRY[name].keys:
        raise CredentialError('Choose a provider that supports an API key.')
    return REGISTRY[name]

def _target(name):
    # Keep the existing Windows credential slot; evidence IDs are independent.
    return PREFIX + ('urlvoid' if name == 'apivoid' else name)


def resolve(name):
    source = _source(name)
    saved = _read(_target(name))
    return saved or next((os.environ[k] for k in source.keys if os.getenv(k)), None)

def status(name):
    source = _source(name)
    try:
        saved = bool(_read(_target(name))); error = None
    except CredentialError as exc:
        saved = False; error = str(exc)
    environment = any(os.getenv(k) for k in source.keys)
    return dict(configured=(saved or environment) and error is None, saved=saved,
                environment=environment, origin='saved' if saved else 'environment' if environment else 'missing', error=error)

def save(name, value):
    _source(name)
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > 2048 or any(ord(c) < 33 or ord(c) > 126 for c in value.strip()):
        raise CredentialError('Enter a nonempty API key without spaces, up to 2,048 characters.')
    _write(_target(name), value.strip())

def remove(name):
    _source(name)
    _delete(_target(name))
