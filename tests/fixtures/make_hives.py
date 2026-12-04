"""
Build small synthetic registry hives for the test suite.

This writer is independent of the TypeScript parser. Its output is also
checked with the third-party `regipy` library (see check_with_regipy.py) so
that the fixtures are known to be valid hives.

Outputs (next to this script):
  clean.hiv            clean hive with keys, value types, big data, a deleted key
  dirty.hiv            same hive marked dirty, with one value changed only in the log
  dirty.hiv.LOG1       new-format (HvLE) transaction log holding the change
  NTUSER.DAT, SYSTEM, SOFTWARE, SAM  tiny hives for the bookmark tests
"""
import os
import struct

HERE = os.path.dirname(os.path.abspath(__file__))
FT = 133000000000000000  # 2022-06-19 (a FILETIME)
NONE = 0xFFFFFFFF


def marvin32(data: bytes, seed: int = 0x82EF4D887A4E55C5) -> int:
    lo = seed & 0xFFFFFFFF
    hi = (seed >> 32) & 0xFFFFFFFF
    M = 0xFFFFFFFF

    def rotl(x, n):
        return ((x << n) | (x >> (32 - n))) & M

    def mix():
        nonlocal lo, hi
        hi ^= lo
        lo = rotl(lo, 20)
        lo = (lo + hi) & M
        hi = rotl(hi, 9)
        hi ^= lo
        lo = rotl(lo, 27)
        lo = (lo + hi) & M
        hi = rotl(hi, 19)

    i = 0
    n = len(data)
    while i + 4 <= n:
        lo = (lo + struct.unpack_from('<I', data, i)[0]) & M
        mix()
        i += 4
    rem = n - i
    final = 0x80
    if rem == 1:
        final = 0x8000 | data[i]
    elif rem == 2:
        final = 0x800000 | data[i] | (data[i + 1] << 8)
    elif rem == 3:
        final = 0x80000000 | data[i] | (data[i + 1] << 8) | (data[i + 2] << 16)
    lo = (lo + final) & M
    mix()
    mix()
    return (hi << 32) | lo


class Builder:
    def __init__(self, hbin_pages=4):
        self.size = hbin_pages * 4096
        self.data = bytearray(self.size)
        self.pos = 32
        self.free_cells = []

    def alloc(self, payload: bytes) -> int:
        size = (len(payload) + 4 + 7) & ~7
        off = self.pos
        struct.pack_into('<i', self.data, off, -size)
        self.data[off + 4:off + 4 + len(payload)] = payload
        self.pos += size
        assert self.pos <= self.size, 'hbin full'
        return off

    def free(self, payload: bytes) -> int:
        """Write a cell that looks deleted (positive size)."""
        off = self.alloc(payload)
        size = -struct.unpack_from('<i', self.data, off)[0]
        struct.pack_into('<i', self.data, off, size)
        return off

    def patch_u32(self, cell_off: int, field: int, value: int):
        struct.pack_into('<I', self.data, cell_off + 4 + field, value)

    def nk(self, name: str, parent: int, flags=0x20, ts=FT) -> int:
        nb = name.encode('latin-1') if flags & 0x20 else name.encode('utf-16-le')
        body = struct.pack('<2sHQ' + 'I' * 15 + 'HH', b'nk', flags, ts, 0, parent, 0, 0, NONE, NONE, 0, NONE,
                           NONE, NONE, 0, 0, 0, 0, 0, len(nb), 0) + nb
        return self.alloc(body)

    def vk(self, name: str, typ: int, data: bytes, big=False, ascii_name=True) -> int:
        nb = name.encode('latin-1') if ascii_name else name.encode('utf-16-le')
        flags = 1 if ascii_name else 0
        if len(data) <= 4:
            size = len(data) | 0x80000000
            inline = data.ljust(4, b'\0')
            dataoff = struct.unpack('<I', inline)[0]
        elif big:
            segs = []
            for i in range(0, len(data), 16344):
                segs.append(self.alloc(data[i:i + 16344]))
            lst = self.alloc(b''.join(struct.pack('<I', s) for s in segs))
            dataoff = self.alloc(struct.pack('<2sHI', b'db', len(segs), lst))
            size = len(data)
        else:
            dataoff = self.alloc(data)
            size = len(data)
        return self.alloc(struct.pack('<2sHIIIHH', b'vk', len(nb), size, dataoff, typ, flags, 0) + nb)

    def set_values(self, key: int, values):
        if not values:
            return
        lst = self.alloc(b''.join(struct.pack('<I', v) for v in values))
        self.patch_u32(key, 0x24, len(values))
        self.patch_u32(key, 0x28, lst)

    def set_subkeys(self, key: int, subkeys, names):
        # lh list: offset + hash (hash value is not checked by readers)
        body = struct.pack('<2sH', b'lh', len(subkeys)) + b''.join(
            struct.pack('<II', s, hash_name(n)) for s, n in zip(subkeys, names))
        lst = self.alloc(body)
        self.patch_u32(key, 0x14, len(subkeys))
        self.patch_u32(key, 0x1C, lst)

    def finish(self, root: int, minor=5, seq=(1, 1), name='test') -> bytes:
        # leftover space becomes one free cell
        if self.pos < self.size:
            struct.pack_into('<i', self.data, self.pos, self.size - self.pos)
        hb = bytearray(self.data)
        hb[0:4] = b'hbin'
        struct.pack_into('<III', hb, 4, 0, self.size, 0)
        base = bytearray(4096)
        base[0:4] = b'regf'
        struct.pack_into('<IIQIIIIIII', base, 4, seq[0], seq[1], FT, 1, minor, 0, 1, root, self.size, 1)
        nm = name.encode('utf-16-le')[:64]
        base[0x30:0x30 + len(nm)] = nm
        struct.pack_into('<I', base, 0x1FC, checksum(base))
        return bytes(base) + bytes(hb)


def hash_name(n: str) -> int:
    h = 0
    for c in n.upper():
        h = (h * 37 + ord(c)) & 0xFFFFFFFF
    return h


def checksum(base: bytes) -> int:
    x = 0
    for i in range(0, 0x1FC, 4):
        x ^= struct.unpack_from('<I', base, i)[0]
    if x == 0xFFFFFFFF:
        return 0xFFFFFFFE
    if x == 0:
        return 1
    return x


def sz(s: str) -> bytes:
    return (s + '\0').encode('utf-16-le')


def tree(b: Builder, spec, parent=NONE, root=False):
    """spec = (name, values[(name,type,data[,big])], children[spec...], ts)"""
    name, values, children = spec[0], spec[1], spec[2]
    ts = spec[3] if len(spec) > 3 else FT
    k = b.nk(name, parent, 0x2C if root else 0x20, ts)
    kids = [tree(b, c, k) for c in children]
    if kids:
        order = sorted(range(len(kids)), key=lambda i: children[i][0].upper())
        b.set_subkeys(k, [kids[i] for i in order], [children[i][0] for i in order])
    vals = []
    for v in values:
        big = len(v) > 3 and v[3]
        vals.append(b.vk(v[0], v[1], v[2], big=big, ascii_name=all(ord(c) < 128 for c in v[0])))
    b.set_values(k, vals)
    return k


def build_main(dirty=False):
    b = Builder(hbin_pages=16)
    big = bytes((i * 7) & 0xFF for i in range(40000))
    spec = ('ROOT', [], [
        ('Software', [], [
            ('Vendor', [
                ('', 1, sz('default value')),
                ('Path', 1, sz('C:\\Program Files\\Vendor\\app.exe')),
                ('Expand', 2, sz('%SystemRoot%\\system32')),
                ('Count', 4, struct.pack('<I', 42)),
                ('BigEndian', 5, struct.pack('>I', 7)),
                ('Quad', 11, struct.pack('<Q', 1234567890123)),
                ('Multi', 7, sz('one') + sz('two') + b'\0\0'),
                ('Blob', 3, bytes(range(16))),
                ('Big', 3, big, True),
                ('Ünïcode', 1, sz('wide name')),
            ], []),
        ]),
        ('System', [('Marker', 1, sz('before'))], []),
    ])
    root = tree(b, spec, root=True)
    # A deleted key with one value, left in free cells.
    dv = b.vk('GoneValue', 1, sz('deleted data'))
    dvl = b.alloc(struct.pack('<I', dv))
    dk_body = struct.pack('<2sHQ' + 'I' * 15 + 'HH', b'nk', 0x20, FT, 0, root, 0, 0, NONE, NONE, 1, dvl,
                          NONE, NONE, 0, 0, 0, 0, 0, len(b'DeletedKey'), 0) + b'DeletedKey'
    dk = b.free(dk_body)
    dv_data = struct.unpack_from('<I', b.data, dv + 4 + 8)[0]
    for off in (dv, dvl, dv_data):
        size = -struct.unpack_from('<i', b.data, off)[0]
        struct.pack_into('<i', b.data, off, size)
    return b, root


def write(name, data):
    with open(os.path.join(HERE, name), 'wb') as f:
        f.write(data)


def find_marker(data: bytes) -> int:
    return data.index('before'.encode('utf-16-le'))


def main():
    b, root = build_main()
    clean = b.finish(root, name='clean.hiv')
    write('clean.hiv', clean)

    # Dirty hive: primary file still says "before"; the log changes it to "after!".
    dirty = bytearray(b.finish(root, seq=(6, 5), name='dirty.hiv'))
    write('dirty.hiv', bytes(dirty))
    marker_abs = find_marker(dirty)
    page_rel = ((marker_abs - 4096) // 4096) * 4096
    page = bytearray(dirty[4096 + page_rel:4096 + page_rel + 4096])
    m = marker_abs - 4096 - page_rel
    page[m:m + 12] = 'after!'.encode('utf-16-le')

    log_base = bytearray(dirty[:512])
    struct.pack_into('<I', log_base, 0x1C, 6)  # file type: new-format log
    struct.pack_into('<II', log_base, 4, 5, 5)
    struct.pack_into('<I', log_base, 0x1FC, checksum(log_base))

    hbins_size = len(dirty) - 4096
    refs = struct.pack('<II', page_rel, 4096)
    body = refs + bytes(page)
    size = ((40 + len(body) + 511) // 512) * 512
    entry = bytearray(size)
    struct.pack_into('<4sIIIII', entry, 0, b'HvLE', size, 0, 5, hbins_size, 1)
    entry[40:40 + len(body)] = body
    h1 = marvin32(bytes(entry[40:]))
    struct.pack_into('<Q', entry, 0x18, h1)
    h2 = marvin32(bytes(entry[:32]))
    struct.pack_into('<Q', entry, 0x20, h2)
    write('dirty.hiv.LOG1', bytes(log_base) + bytes(entry))

    write('NTUSER.DAT', build_ntuser())
    write('SYSTEM', build_system())
    write('SOFTWARE', build_software())
    write('SAM', build_sam())


def rot13(s):
    out = []
    for c in s:
        if 'a' <= c <= 'z':
            out.append(chr((ord(c) - 97 + 13) % 26 + 97))
        elif 'A' <= c <= 'Z':
            out.append(chr((ord(c) - 65 + 13) % 26 + 65))
        else:
            out.append(c)
    return ''.join(out)


def mru(*idx):
    return b''.join(struct.pack('<I', i) for i in idx) + struct.pack('<I', 0xFFFFFFFF)


def guid_le(g):
    import uuid
    return uuid.UUID(g).bytes_le


def qw(n):
    return struct.pack('<Q', n)


def dw(n):
    return struct.pack('<I', n)


def systemtime(y, mo, d, h, mi, sec, ms=0, dow=0):
    return struct.pack('<8H', y, mo, dow, d, h, mi, sec, ms)


def shim_win10(entries):
    """entries: [(path, filetime)] -> AppCompatCache value in the Windows 10 format."""
    out = bytearray(0x34)
    struct.pack_into('<I', out, 0, 0x34)
    for path, ft in entries:
        p = path.encode('utf-16-le')
        body = struct.pack('<H', len(p)) + p + qw(ft) + dw(0)
        out += b'10ts' + dw(0) + dw(len(body)) + body
    return bytes(out)


def file_entry(name, folder=True):
    """A shell item for a file or folder with a version 9 0xBEEF0004 block holding the long name."""
    short = (name.upper()[:8] + '\0').encode('ascii')
    if len(short) % 2:
        short += b'\0'
    head = struct.pack('<BBIIH', 0x31 if folder else 0x32, 0, 0, 0, 0x10 if folder else 0x20) + short
    long = (name + '\0').encode('utf-16-le')
    ext_body = struct.pack('<IIIH', 0xBEEF0004, 0, 0, 0x2E) + struct.pack('<H', 0) + qw(0) + qw(0) + struct.pack('<H', 0) + dw(0) + dw(0) + long
    ext = struct.pack('<HH', 4 + len(ext_body) + 2, 9) + ext_body + struct.pack('<H', 0x14)
    item = head + ext
    return struct.pack('<H', len(item) + 2) + item


def pidl(*parts):
    return b''.join(parts) + b'\0\0'


def root_item(g):
    body = struct.pack('<BB', 0x1F, 0x50) + guid_le(g)
    return struct.pack('<H', len(body) + 2) + body


def volume_item(letter):
    body = bytes([0x2F]) + (letter + ':\\').encode('ascii') + b'\0' * 19
    return struct.pack('<H', len(body) + 2) + body


def task_actions(cmd, args):
    def s(x):
        b = x.encode('utf-16-le')
        return dw(len(b)) + b
    return struct.pack('<H', 3) + s('Author') + struct.pack('<H', 0x6666) + s('') + s(cmd) + s(args) + s('') + struct.pack('<H', 0)


def build_ntuser():
    b = Builder(hbin_pages=8)
    osp_pidl = pidl(root_item('20D04FE0-3AEA-1069-A2D8-08002B30309D'), volume_item('C'), file_entry('Evidence'), file_entry('report final.docx', folder=False))
    lv_pidl = pidl(root_item('20D04FE0-3AEA-1069-A2D8-08002B30309D'), volume_item('D'), file_entry('Cases'))
    ua = bytearray(72)
    struct.pack_into('<IIII', ua, 0, 0, 5, 3, 65000)
    struct.pack_into('<Q', ua, 60, FT)
    exe = rot13('{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\notepad.exe')
    spec = ('ROOT', [], [
        ('Environment', [], []),
        ('Software', [], [('Microsoft', [], [('Windows', [], [('CurrentVersion', [], [
            ('Run', [('Updater', 1, sz('C:\\Users\\u\\AppData\\upd.exe'))], []),
            ('RunOnce', [('!Keep', 1, sz('C:\\Users\\u\\AppData\\keep.exe'))], []),
            ('Applets', [], [('Paint', [], [('Recent File List', [('File1', 1, sz('C:\\Users\\u\\Pictures\\new.png')), ('File2', 1, sz('C:\\Users\\u\\Pictures\\old.png'))], [])])]),
            ('Policies', [], [('Explorer', [('NoInstrumentation', 4, dw(1)), ('NoRecycleFiles', 4, dw(1))], [])]),
            ('Explorer', [], [
                ('RecentDocs', [
                    ('MRUListEx', 3, mru(1, 0)),
                    ('0', 3, sz('old.txt') + b'\x00' * 6),
                    ('1', 3, sz('new.docx') + b'\x00' * 6),
                ], [('.txt', [('MRUListEx', 3, mru(0)), ('0', 3, sz('old.txt') + b'\x00' * 6)], [])]),
                ('TypedPaths', [('url1', 1, sz('C:\\Evidence')), ('url2', 1, sz('\\\\server\\share'))], []),
                ('WordWheelQuery', [('MRUListEx', 3, mru(0)), ('0', 3, sz('secret plans'))], []),
                ('UserAssist', [], [('{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}', [], [
                    ('Count', [(exe, 3, bytes(ua))], []),
                ]), ('Settings', [('NoLog', 4, dw(1))], [])]),
                ('RunMRU', [('MRUList', 1, sz('ba')), ('a', 1, sz('cmd\\1')), ('b', 1, sz('powershell -ep bypass\\1'))], []),
                ('ComDlg32', [], [
                    ('OpenSavePidlMRU', [], [('docx', [('MRUListEx', 3, mru(0)), ('0', 3, osp_pidl)], [])]),
                    ('LastVisitedPidlMRU', [('MRUListEx', 3, mru(0)), ('0', 3, sz('WINWORD.EXE') + lv_pidl)], []),
                    ('CIDSizeMRU', [('MRUListEx', 3, mru(0)), ('0', 3, sz('notepad.exe') + b'\0' * 8)], []),
                ]),
                ('MountPoints2', [], [
                    ('{aaaaaaaa-1111-2222-3333-444444444444}', [], [], FT + 30000000),
                    ('##fileserver#evidence', [('_LabelFromReg', 1, sz('Evidence'))], [], FT + 40000000),
                ]),
                ('StartupApproved', [], [('Run', [
                    ('Updater', 3, dw(3) + qw(FT + 50000000)),
                    ('OneDrive', 3, dw(2) + qw(0)),
                ], [])]),
                ('BitBucket', [], [('Volume', [], [('{aaaaaaaa-1111-2222-3333-444444444444}', [('NukeOnDelete', 4, dw(1))], [])])]),
                ('User Shell Folders', [('Desktop', 2, sz('%USERPROFILE%\\Desktop')), ('Personal', 2, sz('\\\\fileserver\\home\\docs'))], []),
            ]),
        ])]),
            ('Search Assistant', [], [('ACMru', [], [('5603', [('000', 1, sz('passwords.xls')), ('001', 1, sz('budget'))], [])])]),
            ('Windows NT', [], [('CurrentVersion', [], [('Windows', [('load', 1, sz('C:\\Users\\u\\AppData\\load.exe')), ('run', 1, sz(''))], [])])]),
            ('Internet Explorer', [], [
                ('LowRegistry', [], [('Audio', [], [('PolicyConfig', [], [('PropertyStore', [], [
                    ('4b799061_0', [('', 1, sz('{0.0.0.00000000}.{e64c029e-480d-424c-a775-2fd663e1442f}|\\Device\\TrueCryptVolumeP\\Tor\\App\\Firefox\\firefox.exe%b{00000000-0000-0000-0000-000000000000}'))], []),
                ])])])]),
                ('TypedURLs', [('url1', 1, sz('https://example.org/upload')), ('url2', 1, sz('C:\\Temp'))], []),
                ('TypedURLsTime', [('url1', 3, qw(FT + 60000000)), ('url2', 3, qw(FT))], []),
            ]),
            ('Terminal Server Client', [], [
                ('Default', [('MRU0', 1, sz('10.0.0.5')), ('MRU1', 1, sz('dc01.corp.local'))], []),
                ('Servers', [], [('10.0.0.5', [('UsernameHint', 1, sz('CORP\\admin'))], [])]),
            ]),
            ('Office', [], [('Word', [], [('Addins', [], [('Evil.Connect', [('FriendlyName', 1, sz('Evil Connect')), ('LoadBehavior', 4, dw(3))], [])])]), ('16.0', [], [
                ('Word', [], [
                    ('User MRU', [], [('LiveId_ABC', [], [('File MRU', [('Item 1', 1, sz('[F00000000][T01D8836A1C9D8000][O00000000]*C:\\Users\\u\\Documents\\plan.docx'))], [])])]),
                    ('Security', [], [('Trusted Documents', [], [('TrustRecords', [
                        ('%USERPROFILE%/Downloads/invoice.docm', 3, qw(FT) + b'\0' * 12 + dw(0x7FFFFFFF)),
                    ], [])])]),
                ]),
                ('Common', [], [('Identity', [], [('Identities', [], [('id1_ADAL', [('EmailAddress', 1, sz('john@example.org')), ('FriendlyName', 1, sz('John'))], [])])])]),
            ])]),
        ]),
            ('Sysinternals', [], [('PsExec', [('EulaAccepted', 4, dw(1))], [])]),
            ('Adobe', [], [('Acrobat Reader', [], [('DC', [], [('AVGeneral', [], [('cRecentFiles', [], [
                ('c1', [('tDIText', 3, b'/C/Users/u/Downloads/invoice.pdf'), ('tFileName', 3, b'invoice.pdf'), ('uPageCount', 4, dw(3)), ('uFileSize', 4, dw(52011)), ('sDate', 3, b"D:20240301091500+05'00'")], []),
                ('c2', [('tDIText', 3, '/C/Users/u/old.pdf'.encode('utf-16-le')), ('sDate', 3, b'D:20240201080000Z')], []),
                ('c10', [('tDIText', 3, b'/C/x.pdf'), ('sDate', 3, b'D:20240101')], []),
            ])])])])]),
            ('RealVNC', [], [('vncviewer', [], [('MRU', [('00', 1, sz('10.0.0.9:1')), ('Order', 3, b'\x00')], [])])]),
        ]),
    ])
    return b.finish(tree(b, spec, root=True), name='NTUSER.DAT')


def build_system():
    b = Builder(hbin_pages=10)
    shim = shim_win10([('\\??\\C:\\Tools\\mimikatz.exe', FT + 70000000), ('C:\\Windows\\notepad.exe', FT)])
    ftb = struct.pack('<Q', FT)
    props = ('Properties', [], [('{83da6326-97a6-4088-9453-a1923f573b29}', [], [
        ('0064', [('', 0xFFFF0010, ftb)], []),
        ('0066', [('', 0xFFFF0010, struct.pack('<Q', FT + 10000000))], []),
        ('0067', [('', 0xFFFF0010, struct.pack('<Q', FT + 20000000))], []),
    ])])
    usb_path = '_??_USBSTOR#Disk&Ven_Kingston&Prod_DataTraveler&Rev_1.00#ABC123&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}'
    spec = ('ROOT', [], [
        ('Select', [('Current', 4, struct.pack('<I', 1))], []),
        ('MountedDevices', [
            ('\\DosDevices\\E:', 3, sz(usb_path)[:-2]),
            ('\\DosDevices\\C:', 3, struct.pack('<IQ', 0x12345678, 1048576)),
            ('\\DosDevices\\T:', 3, b'TrueCryptVolumeT'),
            ('\\DosDevices\\F:', 3, sz('\\??\\STORAGE#RemovableMedia#7&24e8d74f&0&RM#{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}')[:-2]),
        ], []),
        ('ControlSet001', [], [
            ('Control', [], [
                ('ComputerName', [], [('ComputerName', [('ComputerName', 1, sz('WORKSTATION-7'))], [])]),
                ('TimeZoneInformation', [
                    ('TimeZoneKeyName', 1, sz('Pakistan Standard Time')),
                    ('Bias', 4, struct.pack('<i', -300)),
                ], []),
                ('Session Manager', [], [
                    ('AppCompatCache', [('AppCompatCache', 3, shim)], []),
                    ('KnownDLLs', [('kernel32', 1, sz('kernel32.dll')), ('ntdll', 1, sz('ntdll.dll'))], []),
                    ('Memory Management', [('ClearPageFileAtShutdown', 4, dw(1))], [('PrefetchParameters', [('EnablePrefetcher', 4, dw(0))], [])]),
                ]),
                ('Windows', [('ShutdownTime', 3, qw(FT + 80000000))], []),
                ('FileSystem', [('NtfsDisableLastAccessUpdate', 4, dw(0x80000003)), ('MaximumTunnelEntries', 4, dw(0))], []),
                ('Power', [('HibernateEnabled', 4, dw(0))], []),
                ('CrashControl', [('CrashDumpEnabled', 4, dw(0)), ('DumpFile', 2, sz('%SystemRoot%\\MEMORY.DMP'))], []),
                ('Terminal Server', [('fDenyTSConnections', 4, dw(0))], [
                    ('WinStations', [], [('RDP-Tcp', [('UserAuthentication', 4, dw(0)), ('PortNumber', 4, dw(3389))], [])]),
                ]),
                ('Lsa', [('DisableRestrictedAdmin', 4, dw(0))], []),
            ]),
            ('Enum', [], [
                ('Root', [], [('LEGACY_EVILSVC', [], [('0000', [('Service', 1, sz('EvilSvc')), ('DeviceDesc', 1, sz('Evil Service'))], [], FT + 120000000)], FT + 5000000)]),
                ('USBSTOR', [], [('Disk&Ven_Kingston&Prod_DataTraveler&Rev_1.00', [], [
                    ('ABC123&0', [('FriendlyName', 1, sz('Kingston DataTraveler USB Device'))], [props]),
                ]), ('Disk&Ven_Generic-&Prod_Multi-Card&Rev_1.00', [], [
                    ('20071114173400000&0', [('FriendlyName', 1, sz('Generic- Multi-Card USB Device')), ('ParentIdPrefix', 1, sz('7&24e8d74f&0'))], []),
                ])]),
                ('USB', [], [('VID_0951&PID_1666', [], [
                    ('ABC123', [('DeviceDesc', 1, sz('@usb.inf,%usb.devicedesc%;USB Mass Storage Device')),
                                ('Service', 1, sz('USBSTOR'))], [props]),
                ])]),
            ]),
            ('Services', [], [
                ('bam', [], [('State', [], [('UserSettings', [], [('S-1-5-21-1-2-3-1001', [
                    ('\\Device\\HarddiskVolume3\\Tools\\mimikatz.exe', 3, qw(FT + 90000000) + b'\0' * 16),
                    ('Version', 4, dw(1)),
                ], [])])])]),
                ('EvilSvc', [('ImagePath', 2, sz('C:\\Windows\\Temp\\svc.exe')), ('Start', 4, dw(2)), ('Type', 4, dw(0x10)), ('ObjectName', 1, sz('LocalSystem')), ('DisplayName', 1, sz('Evil Service'))], []),
                ('SharedAccess', [], [('Parameters', [], [('FirewallPolicy', [], [
                    ('PublicProfile', [('EnableFirewall', 4, dw(0))], []),
                    ('StandardProfile', [('EnableFirewall', 4, dw(1))], [('AuthorizedApplications', [], [('List', [('C:\\Windows\\Temp\\svc.exe', 1, sz('C:\\Windows\\Temp\\svc.exe:*:Enabled:svc'))], [])])]),
                ])])]),
                ('LanmanServer', [], [('Shares', [('Loot', 7, sz('CSCFlags=0') + sz('MaxUses=4294967295') + sz('Path=C:\\Loot') + sz('Permissions=0') + sz('Type=0') + b'\0\0')], [])]),
                ('BTHPORT', [], [('Parameters', [], [('Devices', [], [('a1b2c3d4e5f6', [('Name', 3, b'Galaxy Buds\0'), ('LastSeen', 11, qw(FT + 10000000))], [])])])]),
                ('Tcpip', [], [('Parameters', [('Hostname', 1, sz('workstation-7'))], [
                ('PersistentRoutes', [('10.9.0.0,255.255.0.0,192.168.1.254,1', 1, sz(''))], []),
                ('Interfaces', [], [('{11111111-2222-3333-4444-555555555555}', [
                    ('EnableDHCP', 4, struct.pack('<I', 1)),
                    ('DhcpIPAddress', 1, sz('192.168.1.20')),
                    ('DhcpServer', 1, sz('192.168.1.1')),
                    ('LeaseObtainedTime', 4, struct.pack('<I', 1700000000)),
                ], [])]),
            ])])]),
        ]),
        ('ControlSet002', [], [('Services', [], [
            ('EvilSvc', [('ImagePath', 2, sz('C:\\Windows\\System32\\good.exe')), ('Start', 4, dw(3)), ('Type', 4, dw(0x10))], []),
            ('OldSvc', [('ImagePath', 2, sz('C:\\old.exe')), ('Start', 4, dw(2))], []),
        ])]),
    ])
    return b.finish(tree(b, spec, root=True), name='SYSTEM')


def build_software():
    b = Builder(hbin_pages=10)
    dyn = dw(3) + qw(FT) + qw(FT + 100000000) + dw(3) + dw(0) + qw(FT + 100000000)
    acts = task_actions('C:\\Windows\\Temp\\beacon.exe', '-silent')
    sid = 'S-1-5-21-1-2-3-1001'
    spec = ('ROOT', [], [
        ('LANDesk', [], [('ManagementSuite', [], [('WinClient', [], [('SoftwareMonitoring', [], [('MonitorLog', [], [
            ('C:/Tools/nc.exe', [('Current User', 1, sz('CORP\\admin')), ('First Started', 3, qw(FT)), ('Last Started', 3, qw(FT + 130000000)), ('Total Runs', 4, dw(4)), ('Total Duration', 4, dw(120))], []),
        ])])])])]),
        ('Classes', [], [('CLSID', [], [
            ('{AAAA0001-0000-0000-0000-000000000001}', [('', 1, sz('Path-less extension'))], [('InprocServer32', [('', 2, sz('ntshrui.dll'))], [])]),
            ('{AAAA0002-0000-0000-0000-000000000002}', [('', 1, sz('Full path extension'))], [('InprocServer32', [('', 2, sz('C:\\Windows\\System32\\shdocvw.dll'))], [])]),
            ('{BBBB0001-0000-0000-0000-000000000001}', [('', 1, sz('Toolbar Helper'))], [('InprocServer32', [('', 2, sz('C:\\ProgramData\\tb\\bho.dll'))], [])]),
        ])]),
        ('Microsoft', [], [
            ('Windows', [], [('CurrentVersion', [], [
                ('Run', [('SecurityHealth', 2, sz('%windir%\\system32\\SecurityHealthSystray.exe')),
                         ('Up\u202Edate', 1, sz('powershell -enc SQBFAFgA')),
                         ('Blob', 3, b'MZ\x90\x00' + bytes(60)),
                         ('Packed', 1, sz('TVqQAAMAAAAEAAAA//8AALgAAAA')),
                         ('BigCfg', 3, bytes(5000))], []),
                ('Authentication', [], [('LogonUI', [('LastLoggedOnUser', 1, sz('.\\analyst')), ('LastLoggedOnUserSID', 1, sz(sid))], [])]),
                ('Explorer', [], [
                    ('StartupApproved', [], [('Run', [('SecurityHealth', 3, dw(6) + qw(0))], [])]),
                    ('Browser Helper Objects', [], [('{BBBB0001-0000-0000-0000-000000000001}', [], [])]),
                ]),
                ('Shell Extensions', [], [('Approved', [
                    ('{AAAA0001-0000-0000-0000-000000000001}', 1, sz('Sharing extension')),
                    ('{AAAA0002-0000-0000-0000-000000000002}', 1, sz('')),
                ], [])]),
                ('Uninstall', [], [('{APP-1}', [
                    ('DisplayName', 1, sz('7-Zip 23.01')),
                    ('DisplayVersion', 1, sz('23.01')),
                    ('Publisher', 1, sz('Igor Pavlov')),
                    ('InstallDate', 1, sz('20240105')),
                ], [])]),
            ])]),
            ('Office', [], [('Excel', [], [('Addins', [], [('Machine.Addin', [('LoadBehavior', 4, dw(2)), ('Manifest', 1, sz('file:///C:/addins/m.vsto|vstolocal'))], [])])])]),
            ('Windows Defender', [], [('Exclusions', [], [('Paths', [('C:\\Windows\\Temp', 4, dw(0))], [])])]),
            ('Windows NT', [], [('CurrentVersion', [
                ('ProductName', 1, sz('Windows 10 Pro')),
                ('CSDVersion', 1, sz('Service Pack 1')),
                ('CurrentBuild', 1, sz('22631')),
                ('DisplayVersion', 1, sz('23H2')),
                ('InstallDate', 4, struct.pack('<I', 1700000000)),
                ('RegisteredOwner', 1, sz('john')),
            ], [
                ('NetworkCards', [], [('7', [('ServiceName', 1, sz('{11111111-2222-3333-4444-555555555555}')), ('Description', 1, sz('Intel(R) PRO/1000 MT'))], [])]),
                ('ProfileList', [], [(sid, [
                    ('ProfileImagePath', 2, sz('C:\\Users\\analyst')),
                    ('LocalProfileLoadTimeLow', 4, dw(FT & 0xFFFFFFFF)),
                    ('LocalProfileLoadTimeHigh', 4, dw(FT >> 32)),
                ], [])]),
                ('Winlogon', [('Shell', 1, sz('explorer.exe, evil.exe')), ('AutoAdminLogon', 1, sz('1')), ('DefaultPassword', 1, sz('hunter2'))], [
                    ('Notify', [], [('evilnotify', [('DllName', 2, sz('C:\\Windows\\Temp\\n.dll')), ('Logon', 1, sz('WLEventLogon')), ('Impersonate', 4, dw(1))], [])]),
                ]),
                ('Windows', [('AppInit_DLLs', 1, sz('C:\\Windows\\Temp\\hook.dll')), ('LoadAppInit_DLLs', 4, dw(1))], []),
                ('Svchost', [('netsvcs', 7, sz('BITS') + sz('EvilSvc') + b'\0\0'), ('LocalService', 7, sz('nsi') + b'\0\0')], []),
                ('AppCompatFlags', [], [
                    ('Custom', [], [('notepad.exe', [('{11112222-3333-4444-5555-666677778888}.sdb', 11, qw(FT))], [])]),
                    ('InstalledSDB', [], [
                        ('{11112222-3333-4444-5555-666677778888}', [('DatabasePath', 2, sz('C:\\Windows\\AppPatch\\Custom\\evil.sdb')), ('DatabaseDescription', 1, sz('Fix it')), ('DatabaseInstallTimeStamp', 11, qw(FT + 110000000))], []),
                        ('{99998888-0000-0000-0000-000000000000}', [('DatabasePath', 2, sz('C:\\Windows\\AppPatch\\Custom\\orphan.sdb'))], []),
                    ]),
                ]),
                ('Image File Execution Options', [], [('sethc.exe', [('Debugger', 1, sz('C:\\Windows\\System32\\cmd.exe'))], []), ('notepad.exe', [], [])]),
                ('NetworkList', [], [
                    ('Profiles', [], [('{PROFILE-1}', [
                        ('ProfileName', 1, sz('CoffeeShop WiFi')),
                        ('NameType', 4, dw(0x47)),
                        ('Category', 4, dw(0)),
                        ('DateCreated', 3, systemtime(2024, 3, 1, 9, 15, 0)),
                        ('DateLastConnected', 3, systemtime(2024, 3, 2, 18, 30, 5)),
                    ], [])]),
                    ('Signatures', [], [('Unmanaged', [], [('SIG1', [
                        ('ProfileGuid', 1, sz('{PROFILE-1}')),
                        ('DefaultGatewayMac', 3, bytes([0x00, 0x11, 0x22, 0xAA, 0xBB, 0xCC])),
                    ], [])])]),
                ]),
                ('Schedule', [], [('TaskCache', [], [
                    ('Tasks', [], [
                        ('{TASK-1}', [('Path', 1, sz('\\Updater')), ('Actions', 3, acts), ('DynamicInfo', 3, dyn), ('Author', 1, sz('CORP\\admin'))], []),
                        ('{TASK-2}', [('Path', 1, sz('\\Backup')), ('DynamicInfo', 3, dw(3) + qw(FT) + qw(0) + dw(1) + dw(0) + qw(0))], []),
                    ]),
                    ('Tree', [], [
                        ('Backup', [('Id', 1, sz('{TASK-2}')), ('Index', 4, dw(3)), ('SD', 3, b'\x01\x00\x04\x80')], []),
                        ('Updater', [('Id', 1, sz('{TASK-1}')), ('Index', 4, dw(3))], []),
                    ]),
                ])]),
            ])]),
        ]),
    ])
    return b.finish(tree(b, spec, root=True), name='SOFTWARE')


def sam_user(rid, uname, full, nt_blob, lm_blob=b'\x00\x00\x01\x00'):
    f = bytearray(0x50)
    struct.pack_into('<Q', f, 0x08, FT)            # last login
    struct.pack_into('<Q', f, 0x18, FT - 864000000000)  # password last set
    struct.pack_into('<Q', f, 0x20, 0x7FFFFFFFFFFFFFFF)  # never expires
    struct.pack_into('<I', f, 0x30, rid)
    struct.pack_into('<H', f, 0x38, 0x0210)
    struct.pack_into('<HH', f, 0x40, 2, 17)
    name = uname.encode('utf-16-le')
    fulln = full.encode('utf-16-le')
    v = bytearray(0xCC)
    data = bytearray()
    def put(entry, blob):
        struct.pack_into('<II', v, entry, len(data), len(blob))
        data.extend(blob)
        while len(data) % 4:
            data.append(0)
    put(0x0C, name)
    put(0x18, fulln)
    put(0x9C, lm_blob)
    put(0xA8, nt_blob)
    return bytes(f), bytes(v + data)


def sid_bytes(auth, *subs):
    return struct.pack('<BB', 1, len(subs)) + auth.to_bytes(6, 'big') + b''.join(struct.pack('<I', x) for x in subs)


def alias_c(rid, name, comment, sids):
    nb, cb, mb = name.encode('utf-16-le'), comment.encode('utf-16-le'), b''.join(sids)
    hdr = bytearray(0x34)
    struct.pack_into('<I', hdr, 0, rid)
    struct.pack_into('<II', hdr, 0x10, 0, len(nb))
    struct.pack_into('<II', hdr, 0x1C, len(nb), len(cb))
    struct.pack_into('<III', hdr, 0x28, len(nb) + len(cb), len(mb), len(sids))
    return bytes(hdr) + nb + cb + mb


def build_sam():
    b = Builder(hbin_pages=6)
    # analyst: AES-style NT hash blob (revision 2, 24-byte header + 32 bytes) = a hash is stored.
    f1, v1 = sam_user(1001, 'analyst', 'Case Analyst', struct.pack('<HHI', 0, 2, 0x10) + bytes(16) + b'\x11' * 32)
    # nopass: RC4-style blob with only its 4-byte header = no hash.
    f2, v2 = sam_user(1002, 'nopass', '', struct.pack('<HH', 0, 1))
    admins = alias_c(0x220, 'Administrators', 'Admins', [sid_bytes(5, 21, 1, 2, 3, 500), sid_bytes(5, 21, 1, 2, 3, 1001), sid_bytes(5, 21, 9, 9, 9, 1105)])
    rdu = alias_c(0x22B, 'Remote Desktop Users', '', [])
    spec = ('ROOT', [], [('SAM', [], [('Domains', [], [('Builtin', [], [('Aliases', [], [
        ('00000220', [('C', 3, admins)], []),
        ('0000022B', [('C', 3, rdu)], []),
    ])]), ('Account', [('V', 3, bytes(0x40) + sid_bytes(5, 21, 1, 2, 3))], [('Users', [], [
        ('000003E9', [('F', 3, f1), ('V', 3, v1), ('UserPasswordHint', 3, 'my dog'.encode('utf-16-le') + b'\0\0')], []),
        ('000003EA', [('F', 3, f2), ('V', 3, v2)], []),
        ('Names', [], [('analyst', [('', 0x3E9, b'')], []), ('nopass', [('', 0x3EA, b'')], [])]),
    ])])])])])
    root = tree(b, spec, root=True)
    # A deleted user (RID 1003, "olduser") left in free cells.
    f3, v3 = sam_user(1003, 'olduser', 'Removed Account', struct.pack('<HH', 0, 1))
    vf, vv = b.vk('F', 3, f3), b.vk('V', 3, v3)
    vl = b.alloc(struct.pack('<II', vf, vv))
    body = struct.pack('<2sHQ' + 'I' * 15 + 'HH', b'nk', 0x20, FT + 140000000, 0, root, 0, 0, NONE, NONE, 2, vl,
                       NONE, NONE, 0, 0, 0, 0, 0, len(b'000003EB'), 0) + b'000003EB'
    b.free(body)
    for vk in (vf, vv):
        doff = struct.unpack_from('<I', b.data, vk + 4 + 8)[0]
        for off in (vk, doff):
            struct.pack_into('<i', b.data, off, -struct.unpack_from('<i', b.data, off)[0])
    struct.pack_into('<i', b.data, vl, -struct.unpack_from('<i', b.data, vl)[0])
    return b.finish(root, name='SAM')

if __name__ == '__main__':
    main()
