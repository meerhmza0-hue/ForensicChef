<div align="center">

<img src="docs/images/logo.svg" width="96" height="96" alt="ForensicChef logo">

# ForensicChef

**Parse Windows forensic artifacts entirely in your browser.**
No server, no uploads, no installs. Evidence is opened read-only and never leaves your machine.

[![Runs offline](https://img.shields.io/badge/runs-100%25%20offline-2ea44f)](#-privacy-and-evidence-integrity)
[![Single HTML file](https://img.shields.io/badge/distribution-single%20HTML%20file-blue)](#-quick-start)
[![TypeScript](https://img.shields.io/badge/built%20with-TypeScript-3178c6)](#-development)
[![License](https://img.shields.io/badge/license-TBD-lightgrey)](#-license)

[Quick start](#-quick-start) •
[Parsers](#-parsers) •
[Privacy](#-privacy-and-evidence-integrity) •
[Development](#-development) •
[Contributing](#-contributing)

<img src="docs/images/home.png" alt="ForensicChef home page with one card per parser" width="900">

</div>

---

## ✨ Why ForensicChef?

Inspired by the "everything happens in the page" approach of CyberChef, ForensicChef
brings Windows artifact parsing to the browser so you can triage evidence on any
machine without installing tools or sending case data anywhere.

- **Private by design.** The page cannot make network requests. Nothing is uploaded.
- **Read-only.** Parsers only ever see the bytes. Evidence files are hashed before and after parsing.
- **Parse and present only.** Values are shown as Windows stored them. Timestamps are never
  converted; each one is labelled with how Windows stored it (UTC, local time, or no time zone).
- **One file.** The whole tool is a single self-contained HTML page that works with no network connection.
- **Cross-checked.** Parser output is compared against Eric Zimmerman's tools on real artifacts.

## 🚀 Quick start

### Use the prebuilt page

1. Download [`dist/forensicchef.html`](dist/forensicchef.html).
2. Open it in a current version of Chrome, Edge or Firefox.
3. Pick a parser on the home page and drop in your files or a whole folder.

That's it. No install, no internet connection needed.

### Host it yourself

`forensicchef.html` is a static file, so it can be served from any static host
(Cloudflare Pages, GitHub Pages, an internal web server, a USB stick). Hosting
does not change how it works: the page still runs entirely in each visitor's
browser, and evidence is never sent to the host.

## 🧰 Parsers

| Parser | Input | Highlights |
| --- | --- | --- |
| **Registry** | `SAM`, `SYSTEM`, `SOFTWARE`, `NTUSER.DAT` (and other regf hives), `.LOG1` / `.LOG2` | Explorer-style key tree, all value types, transaction logs applied in memory, deleted keys and values, 80+ quick-check bookmarks |
| **Amcache** | `Amcache.hve` (+ `.LOG1` / `.LOG2`) | Programs, files, drivers and PnP devices with hashes and first-seen times; dashboard and data views |
| **SRUM** | `SRUDB.dat` (optional `SOFTWARE` for names) | App resource use, network usage and connections, energy, push notifications, app timeline |
| **NTFS** | `$MFT`, `$J` + `$Max`, `$LogFile`, `$Boot`, `$I30` | File records, USN change journal and transaction log; paths resolved from `$MFT` when loaded together |
| **Prefetch** | `*.pf` or a Prefetch folder | Run counts, last run times, files and volumes loaded, run timeline |
| **Recycle Bin** | `$I*`, `$R*` or a `$Recycle.Bin` folder | Original paths, sizes and deletion times; download recovered `$R` files (folders as an uncompressed zip) |
| **LNK and Jump Lists** | `*.lnk`, `*.automaticDestinations-ms`, `*.customDestinations-ms`, Recent folder | Target paths, shell items, volume and network details, property stores, DestList entries, hex view |
| **Event logs** | `*.evtx` or a Logs folder | Full record decoding, recovered records from unused chunk space, SIEM-style pipe query language |

An MBR / GPT parser (exported sector files and boot sectors) is in the code but switched off for now. Set `ENABLE_DISK` in `src/main.ts` to `true` to bring it back.

You can load a single file, several files, or a whole folder (drag and drop works
anywhere on the page). Each parser claims only the files it recognises by their
content, so pointing it at a case folder is fine.

### Registry

- Keys, values and every value type, including big-data values and device-property types.
- **Transaction logs** (new HvLE and old DIRT formats) are applied automatically to an
  in-memory copy when loaded with the hive. Log entries are checked with their Marvin32
  hashes and sequence numbers. A switch shows the raw file for comparison.
- **Deleted keys and values** recovered from unallocated cells.
- **Bookmarks** grouped by topic: accounts, devices and USB, execution (UserAssist, BAM,
  ShimCache, ...), files and folders (RecentDocs, Open/Save history, ...), persistence
  (Run keys, services, scheduled tasks, IFEO, ...), network, installed software,
  security settings and system information.
- Hidden or look-alike characters in names (such as right-to-left override) are shown as visible markers.

### Event logs query language

Search with field filters, then pipe the results through steps:

```text
channel=Security EventID IN (4624,4625) LogonType=10
  | stats count by TargetUserName, IpAddress | sort -count
```

Supported steps: `where`, `search`, `table`, `fields`, `sort`, `head`, `tail`,
`dedup`, `stats`, `top`, `rare`, `timeline`, `rex`. The query language can only
read: it cannot write, export or fetch anything.

### Search in every parser

Search runs when you press <kbd>Enter</kbd>. Per-column filters can be combined,
for example `FileName=temp.exe AND Extension=exe`.

## 🔒 Privacy and evidence integrity

- **No network.** The built page carries a Content Security Policy with
  `connect-src 'none'` (and `default-src 'none'`), with its inline script and
  style pinned to their SHA-256 hashes. It cannot call out or load anything from
  outside the file.
- **No writes.** Evidence is read through the browser File API, which cannot write
  back to disk. Transaction logs and fixups are applied to private in-memory copies.
- **Hash verification.** Every evidence file is hashed (SHA-256) when loaded, read
  again after parsing and hashed again. The result is shown per file.
- **No exports.** Results are shown on screen only. The one exception is downloading
  recovered Recycle Bin `$R` content, which is handed back byte for byte.
- **No guessed values.** Timestamps are shown exactly as stored, never shifted to
  another time zone, and empty values stay empty.

## ✅ Validation

Parser output has been compared, value by value, against
[Eric Zimmerman's tools](https://ericzimmerman.github.io/) (RECmd, AppCompatCacheParser,
AmcacheParser, SrumECmd, MFTECmd, PECmd, RBCmd, LECmd, JLECmd and EvtxECmd) on real
Windows artifacts. ForensicChef is an independent project and is not affiliated with
or endorsed by Eric Zimmerman or Kroll.

The repository includes the offline Node scripts used for these comparisons
(`tools/compare-*.ts`, built to `dist/compare-*.mjs`). They read evidence only and
make no network requests, for example:

```bash
node dist/compare-recmd.mjs --hives <hive folder> --dumps <RECmd CSV folder> --out report.md
node dist/compare-evtxecmd.mjs <logs folder> <evtxecmd.csv> report.md
```

## 🛠 Development

Requirements: Node.js 18 or later.

```bash
git clone https://github.com/meerhmza0-hue/ForensicChef.git
cd ForensicChef
npm install
npm test            # unit tests (node:test)
npm run typecheck   # TypeScript checks
npm run build       # writes dist/forensicchef.html and the offline compare tools
```

The build bundles everything with esbuild into one HTML file and generates the
Content Security Policy hashes.

### Project layout

```text
src/core/        plugin contract, loader, hashing, byte and time helpers, ESE reader
src/plugins/     one folder per parser (registry, amcache, srum, ntfs, disk,
                 prefetch, recyclebin, lnk, evtx)
src/ui/          home page, parser pages, filters, hex view, theme
tests/           unit tests and synthetic fixtures
tools/           offline comparison and dump tools (Node)
scripts/         build and test runners
```

### Adding a parser

Each artifact type is a plugin implementing `ArtifactPlugin` (`src/core/plugin.ts`).
A plugin claims the files it understands, opens them read-only and exposes its
views, along with a `route` and a home page `card`. Register it in `src/main.ts`;
the core does not need to change.

## 🤝 Contributing

Issues and pull requests are welcome. When contributing:

- Keep everything client-side. No network calls, CDNs, analytics or remote fonts.
- Never modify evidence. Parse and present only.
- Show values as stored. Don't convert timestamps or fill in assumed values.
- Add tests with synthetic fixtures. Please don't commit real evidence.

## 📄 License

License to be decided. Until a license is added, all rights are reserved by the author.

## 🙏 Acknowledgements

- [CyberChef](https://github.com/gchq/CyberChef) for the idea of a self-contained, in-browser toolbox.
- [Eric Zimmerman's tools](https://ericzimmerman.github.io/) for the reference output used to validate the parsers.
- *Windows Registry Forensics* (Harlan Carvey) for registry interpretation guidance.
