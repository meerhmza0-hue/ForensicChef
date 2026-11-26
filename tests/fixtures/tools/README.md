# Fixture generators

All fixtures are synthetic (documentation IP ranges, made-up hosts and users). Nothing here comes from a real machine.

| Script | Produces |
|---|---|
| `gen-fixtures.cjs` | `audit.log`, `lastlog` — `node gen-fixtures.cjs ../` |
| `gen-codec-vectors.py` | `codec/*.xz`, `codec/*.lz4` from Python's `lzma` (liblzma) and `lz4` (liblz4) — `python3 gen-codec-vectors.py ../codec` |
| `gen-archives.py` | `archive/*` (tar GNU/pax, `.tar.gz`, `.tar.xz`, zip, ZIP64, nested) from the fixtures above with Python's `tarfile` / `zipfile` — `python3 gen-archives.py ..` |
| (shell) | `codec/syslog.xz` = `xz -9 -c syslog`; `codec/syslog.zst` = level-19 `ZSTD_compress` from the system libzstd |
| `gen-journal.py` | A Journal Export Format stream; fed to systemd's own writer to make `journal/*` |

## Journal files

Written by `systemd-journal-remote`, which is not installed by default. It was unpacked (not installed) from the distro packages below; each package's SHA-256 was checked against the distro's GPG-signed package index before use.

| Package | SHA-256 |
|---|---|
| Ubuntu 22.04 `systemd-journal-remote_249.11-0ubuntu3.16_amd64.deb` | `dfa0134c5fd4d7759e55ab5d63121803bc66f8eade21950161cf1bc27fe8715a` |
| Ubuntu 22.04 `libmicrohttpd12_0.9.75-3ubuntu1_amd64.deb` | `6d61f7731d5a66d6d5801cddd8d2b46eefd3bab149cdcb8f7cdf59a5f9d077d1` |
| Debian/Kali `systemd-journal-remote_256.6-1_amd64.deb` | `a8000d0b2c9c2ea9144ffd9193c6eca594037c2c1bb5605238b9c9140c9a8c45` |
| Debian/Kali `libmicrohttpd12t64_1.0.1-2_amd64.deb` | `f4e97bf07652c2903075fd6143d9267df566564d2b8f57cd741229215a6a564d` |

```sh
# after: dpkg-deb -x <each .deb> root ; export LD_LIBRARY_PATH=$PWD/root/usr/lib/x86_64-linux-gnu
python3 gen-journal.py > stream.export
JR=root/usr/lib/systemd/systemd-journal-remote        # root/lib/... on Ubuntu 22.04
# systemd 256: compact layout, one file per compression (the env vars need systemd >= 252)
for c in ZSTD LZ4 XZ 0; do SYSTEMD_JOURNAL_COMPACT=1 SYSTEMD_JOURNAL_COMPRESS=$c $JR -o compact-$c.journal stream.export; done
SYSTEMD_JOURNAL_COMPACT=0 SYSTEMD_JOURNAL_COMPRESS=LZ4 $JR -o regular-lz4.journal stream.export
# systemd 249: regular layout, zstd
$JR -o v249-zstd.journal stream.export
journalctl --file <each>.journal --verify            # all PASS
journalctl --file compact-zstd.journal -o json   > journal.json
journalctl --file compact-zstd.journal -o export > journal.export
gzip -9 -n *.journal                                  # journals are ~8 MB of mostly preallocated zeros
```

Note: in the export format a newline ends a text field, so multi-line values must use the binary field encoding (`gen-journal.py` does).
