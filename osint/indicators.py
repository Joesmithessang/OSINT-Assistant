import ipaddress
import re
from urllib.parse import urlsplit

DOMAIN = re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$', re.I | re.ASCII)
RESERVED = ('localhost', 'local', 'internal', 'test', 'invalid', 'example', 'example.com',
            'example.org', 'example.net', 'onion', 'home.arpa', 'arpa', 'alt')


def identify(value):
    if not isinstance(value, str):
        raise ValueError('Expected an indicator string')
    value = value.strip()
    if not value:
        raise ValueError('Expected an IP, HTTP(S) URL, domain, MD5, SHA-1 or SHA-256')
    value = re.sub(r'^hxxps(?=://)', 'https', value, flags=re.I)
    value = re.sub(r'^hxxp(?=://)', 'http', value, flags=re.I)
    value = value.replace('[.]', '.').replace('(.)', '.')
    if any(c.isspace() or not c.isprintable() or c in '\\<>"' for c in value):
        raise ValueError('Invalid character in indicator')
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        if '%' in value:
            raise ValueError('Scoped addresses are unsupported')
        return 'ip', str(address)
    if len(value) in (32, 40, 64) and re.fullmatch('[a-fA-F0-9]+', value):
        return 'hash', value.lower()
    if value.lower().startswith(('http://', 'https://')):
        parts = urlsplit(value)
        host = parts.hostname
        if not host or '@' in parts.netloc or '%' in host or parts.port == 0:
            raise ValueError('Invalid or credential-bearing URL')
        if ']' in parts.netloc and not re.fullmatch(r'\[[0-9a-fA-F:.]+\](?::[0-9]+)?', parts.netloc):
            raise ValueError('Invalid IPv6 URL authority')
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if host != 'localhost' and not DOMAIN.fullmatch(host.removesuffix('.')):
                raise ValueError('Invalid URL hostname')
        return 'url', value
    domain = value.removesuffix('.').lower()
    if DOMAIN.fullmatch(domain):
        return 'domain', domain
    raise ValueError('Expected an IP, HTTP(S) URL, domain, MD5, SHA-1 or SHA-256')


def eligible(kind, value):
    if not isinstance(value, str):
        return False
    if kind == 'hash':
        return True
    host = (urlsplit(value).hostname if kind == 'url' else value).rstrip('.').lower()
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return not any(host == suffix or host.endswith('.' + suffix) for suffix in RESERVED)
    if address.version == 6 and address.is_site_local:
        return False
    return address.is_global and not address.is_multicast and not address.is_reserved


def subtype(kind, value):
    if not isinstance(value, str):
        raise ValueError('Expected an indicator string')
    if kind == 'ip':
        return 'ipv' + str(ipaddress.ip_address(value).version)
    if kind == 'hash':
        return {32: 'md5', 40: 'sha1', 64: 'sha256'}[len(value)]
    return kind
