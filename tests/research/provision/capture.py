"""Record peer chains on each actual HTTPS GET, before consuming the response."""
import hashlib
import http.client
import os
from pathlib import Path
import ssl
import sys
import time
from urllib.parse import urlsplit, urljoin

base = 'https://github.com/Mavergreen/ca-certs/releases/'
version = '3.135.0-mavericks.8'
targets = {
    'feed': base + 'latest/download/ca-certs.xml',
    'package': base + 'download/' + version + '/ca-certs-' + version + '.pkg',
    'archive': base + 'download/' + version + '/ca-certs-' + version + '-macos-universal.tar.gz',
    'api': 'https://api.github.com/repos/Mavergreen/ca-certs/releases/latest',
    'raw': 'https://raw.githubusercontent.com/Mavergreen/ca-certs/main/README.md',
}
dest = Path(__file__).resolve().parent / 'chains'
allowed = {'github.com', 'api.github.com', 'raw.githubusercontent.com',
           'release-assets.githubusercontent.com', 'objects.githubusercontent.com'}
def fetch(label, url, index):
    for i in range(8):
        u = urlsplit(url)
        if u.scheme != 'https' or u.hostname not in allowed or u.port not in (443, None):
            raise ValueError('unexpected redirect')
        conn = http.client.HTTPSConnection(u.hostname, timeout=20)
        try:
            conn.connect()
            chain = conn.sock.get_unverified_chain()
            assert chain
            conn.request('GET', u.path + ('?' + u.query if u.query else ''),
                         headers={'User-Agent': 'Mavergreen-ca-certs-evaluation'})
            response = conn.getresponse()
            item = '%s-%d' % (label, i)
            folder = dest / item
            folder.mkdir()
            for k, der in enumerate(chain):
                (folder / ('%02d.der' % k)).write_bytes(der)
            print(item, u.hostname, response.status,
                  ','.join(hashlib.sha256(der).hexdigest() for der in chain),
                  sep='\t', file=index, flush=True)
            if response.status not in (301, 302, 303, 307, 308):
                return response.status
            url = urljoin(url, response.getheader('Location'))
        finally:
            conn.close()
    raise ValueError('too many redirects')

if __name__ == '__main__':
    print(sys.version, ssl.OPENSSL_VERSION, os.uname(), os.getuid(), os.geteuid())
    dest.mkdir()
    with (dest / 'manifest.tsv').open('w') as index:
        for label, url in targets.items():
            start = time.monotonic()
            try:
                status = fetch(label, url, index)
            except Exception as err:
                status = type(err).__name__
            print(label, url, status, time.monotonic() - start)
    (dest / 'epoch').write_text(str(int(time.time())) + '\n')
    print((dest / 'manifest.tsv').read_text())
    if not (dest / 'manifest.tsv').stat().st_size:
        raise SystemExit('no captured chains')
