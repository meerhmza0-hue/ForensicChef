"""Build tests/fixtures/archive/* from the existing fixtures with Python's own tarfile / zipfile.

    python3 gen-archives.py ..        (run from tests/fixtures/tools)

Covers ustar, GNU long names, pax headers, gzip / xz wrapping, zip stored + deflate,
ZIP64 records, macOS litter, empty files, symlinks and a nested archive.
"""
import gzip, io, lzma, os, sys, tarfile, zipfile

root = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else '..')
out = os.path.join(root, 'archive')
os.makedirs(out, exist_ok=True)
read = lambda n: open(os.path.join(root, n), 'rb').read()
MTIME = 1732000000  # 2024-11-19, fixed so builds are reproducible

LONG = 'var/log/' + 'deeply/' * 20 + 'auth.log'   # > 100 chars: needs a long-name record
MEMBERS = [
    ('var/log/auth.log', read('auth.log')),
    ('var/log/auth.log.1.gz', read('auth.log.1.gz')),
    ('var/log/syslog', read('syslog')),
    ('var/log/apt/history.log', read('history.log')),
    ('var/log/wtmp', read('wtmp')),
    ('var/log/empty.log', b''),
    (LONG, read('auth.log')),
]

def tar_bytes(fmt):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w', format=fmt) as t:
        d = tarfile.TarInfo('var/log/apt'); d.type = tarfile.DIRTYPE; d.mtime = MTIME; t.addfile(d)
        for name, data in MEMBERS:
            ti = tarfile.TarInfo(name); ti.size = len(data); ti.mtime = MTIME
            t.addfile(ti, io.BytesIO(data))
        s = tarfile.TarInfo('var/log/link.log'); s.type = tarfile.SYMTYPE; s.linkname = 'syslog'; s.mtime = MTIME; t.addfile(s)
    return buf.getvalue()

def write(name, data):
    open(os.path.join(out, name), 'wb').write(data)

write('gnu.tar', tar_bytes(tarfile.GNU_FORMAT))
write('pax.tar.gz', gzip.compress(tar_bytes(tarfile.PAX_FORMAT), mtime=0))
write('ustar.tar.xz', lzma.compress(tar_bytes(tarfile.GNU_FORMAT), format=lzma.FORMAT_XZ))

def zip_bytes(force64=False):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as z:
        for k, (name, data) in enumerate(MEMBERS):
            zi = zipfile.ZipInfo(name, date_time=(2024, 11, 19, 7, 6, 40))
            zi.compress_type = zipfile.ZIP_STORED if k % 2 else zipfile.ZIP_DEFLATED
            with z.open(zi, 'w', force_zip64=force64) as f: f.write(data)
        z.writestr('__MACOSX/var/log/._auth.log', b'\0\5\26\7junk')
        z.writestr(zipfile.ZipInfo('var/log/old/'), b'')  # directory entry
        z.writestr('nested/logs.tar.gz', gzip.compress(tar_bytes(tarfile.GNU_FORMAT), mtime=0))
    return buf.getvalue()

write('collection.zip', zip_bytes())
# Lower the stdlib's ZIP64 thresholds so the central directory and end record use ZIP64 too.
zipfile.ZIP64_LIMIT, zipfile.ZIP_FILECOUNT_LIMIT = 1, 1
write('zip64.zip', zip_bytes(force64=True))
print('wrote', sorted(os.listdir(out)))
