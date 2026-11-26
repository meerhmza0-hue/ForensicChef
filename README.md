# ForensicChef

Linux log forensics that runs entirely in your browser. Drop in `auth.log`, `syslog`, `wtmp`, `btmp` (plain or `.gz`), a whole `/var/log` folder, or a tar/zip of one, and get searchable records plus security views. **Nothing is uploaded**: the production build ships a Content-Security-Policy with `connect-src 'none'`, so the page and its worker cannot make any network request.

## Supported formats
| Format | Notes |
|---|---|
| Syslog text: auth.log, secure, syslog, messages, kern.log | RFC 3164 (no year: see below), RFC 5424, rsyslog ISO-8601; multi-line continuations folded |
| wtmp / btmp / utmp | Linux x86-64 / ARM64 `struct utmp` (384-byte records), IPv4 + IPv6 |
| systemd journal | Binary `*.journal` / `*.journal~` (regular and compact layouts; zstd, lz4 and xz-compressed fields), `journalctl -o json` / `json-seq`, `journalctl -o export`. Objects are walked directly, so unclosed (dirty) journals and ones with damaged indexes still yield their entries. Audit events delivered via the journal go through the auditd parser |
| lastlog | Sparse per-UID `struct lastlog` (292-byte records); last login per UID, survives wtmp wiping |
| audit.log (auditd) | RAW and ENRICHED formats, nested `msg='…'`, hex-decoded `EXECVE` argv / `proctitle` / `cmd`; `serial` links records of one event |
| Web access logs | nginx / Apache common, combined and `vhost_combined`; timezone offsets normalised to UTC |
| Package logs | `dpkg.log`, apt `history.log` (with command line and requesting user), `yum.log`, `dnf.rpm.log` |
| passwd / shadow / group | Including `-` backups; hash *type* is reported, never the hash itself |
| Shell history | bash (incl. `HISTTIMEFORMAT` stamps), zsh extended history, fish |
| gzip / zlib / xz / zstd | Whole files decompressed in the page, including rotated `*.N.gz` |
| Folders and archives | Drop a folder (or use *Choose a folder*), or a `.tar`, `.tar.gz`, `.tar.xz`, `.tar.zst` or `.zip`: every file inside is parsed. tar: ustar, GNU long names, pax; zip: stored/deflate, ZIP64. Archives nested in archives are opened (3 levels). Empty files, links and macOS metadata are skipped and counted |
| Anything else | Plain text, one record per line, leading ISO timestamp detected |

Rotated copies (`auth.log.1`, `auth.log.2.gz`, `messages-20240301`, archived `system@….journal`, `passwd-`) are grouped in the file list under the live file's name. Expand the group to show or hide individual rotations; all of them are merged into one timeline.

**Missing years are never guessed.** Classic syslog (`Jan  4 15:16:01`) and `yum.log` stamps carry no year. Those times are shown as `????-01-04 15:16:01`, exported as ISO 8601 `--01-04T15:16:01Z`, and filtered with `after:????-01-04`. A Dec → Jan jump inside a file is kept in order (`????+1-01-01`). Each such file gets a *No year in log* box in the file list where you can set the real year if you know it.

Formats are detected by content, so renamed evidence files (`evidence-17.txt`) still route to the right parser.

Security events extracted:
- **auth / syslog:** SSH failed/accepted/invalid user/max attempts/pre-auth, PAM failures, sudo commands/failures/denials, su, session open/close, useradd/userdel/groupadd/usermod/passwd.
- **auditd:** logins and auth failures (fed into the SSH attacks view), exec, sudo, account changes, audit rule hits, audit config changes, anomalies, SELinux denials, service start/stop, kernel modules.
- **Web:** `web_attack` with `attack:` sqli, traversal, xss, rce, log4shell, shellshock, file_inclusion, webshell, sensitive_file, admin_probe, scanner, malformed; `attack_status:served` when the server answered 2xx/3xx.
- **Accounts:** extra UID/GID 0, password hash inside `/etc/passwd`, system accounts with a login shell, empty or weak (DES/MD5) hashes, members of admin groups.
- **Commands** (shell history, auditd `EXECVE`, sudo): `technique:` reverse_shell, download_exec, encoded_exec, history_tamper, log_wipe, defense_evasion, credential_access, persistence, account_change, setuid, tunnel, transfer, recon.
- **Packages:** `pkg_install`, `pkg_upgrade`, `pkg_downgrade`, `pkg_remove`, `pkg_purge`.

## Views
- **Overview**: volume timeline (click a bar to drill in), top programs/hosts/severities/events
- **Records**: virtualized table, filter language, field chips (click to filter, shift-click to exclude), CSV/NDJSON export
- **SSH attacks**: failures per source IP, usernames tried, peak rate, and **IPs that failed then succeeded**
- **Logins & reboots**: wtmp session reconstruction (matches `last`), boots, accepted SSH logins
- **Privilege & accounts**: sudo/su timeline, per-user elevation counts, account changes

## Filter syntax
`word` · `"a phrase"` · `field:value` (substring) · `field:=value` (exact) · `/regex/` · `after:2024-03-01T10:00` · `before:…` · prefix `-` to negate.
Fields: `app host pid level message` plus extracted ones (`event user src_ip`/`ip port method command target_user …`).

## Develop
```sh
npm install
npm run dev      # dev server (no CSP, needs HMR websocket)
npm test         # parser + analysis tests against fixtures in tests/fixtures
npm run check    # type check
npm run build    # static site in dist/ with CSP meta tag
npm run preview  # serve dist/ with CSP as a real HTTP header
```
`dist/` is a static site that can be hosted anywhere or opened from a local web server.

## Dependencies
One runtime dependency, [`fzstd`](https://github.com/101arrowz/fzstd) (pure-JS zstd, MIT, no dependencies), pinned to an exact version and bundled into the build. LZ4 and XZ/LZMA2 decoding are implemented in `src/core` and tested byte-for-byte against liblz4 / liblzma output.

Journal fixtures in `tests/fixtures/journal` were written by systemd's own `systemd-journal-remote` (249 and 256) from synthetic entries and pass `journalctl --verify`; they are gzipped because journal files are mostly preallocated zeros.

## Architecture
`src/core` worker protocol, decompression, line splitting · `src/parsers` plugin per format (`detect` + `parse`), registered in `parsers/index.ts` · `src/views` pure analysis/filter functions (unit tested) · `src/ui` Svelte 5 components.
