/**
 * Amcache.hve model. Reads the new-format Amcache (Windows 10 1607 and
 * later: Root\Inventory*) through the Registry viewer's hive reader and turns
 * each category key into a table. Every value Windows stored is shown, as
 * stored: text as text, numbers as decimal, binary as hex. Nothing is
 * reformatted. The few added columns (program name, SHA-1, decoded
 * DriverTimeStamp) are marked as added by ForensicChef in the table notes.
 *
 * Category names follow AmcacheParser's output files so results can be
 * compared side by side.
 */
import type { Column, Row, TimeZoneTag } from '../../core/plugin';
import { filetimeToString, unixToString } from '../../core/time';
import { Hive, type RegKey, type RegValue } from '../registry/hive';
import { decodeValue, typeName } from '../registry/values';

export type CatId =
  | 'assoc' | 'unassoc' | 'programs' | 'shortcuts' | 'driverBinaries' | 'driverPackages'
  | 'devicePnps' | 'deviceContainers' | 'other';

export interface AmRow {
  key: RegKey;
  /** Cell text by column key. */
  cells: Record<string, string>;
}

export interface AmCategory {
  id: CatId;
  name: string;
  /** Registry key under Root. */
  keyName: string;
  description: string;
  columns: Column[];
  rows: AmRow[];
  notes: string[];
}

/** Time zone of stored values, by value name (sources in plans/amcache-plan.md). */
const VALUE_TZ: Record<string, TimeZoneTag> = {
  // PE header TimeDateStamp written out as text. The PE format defines it as
  // seconds since 1970-01-01 00:00 (time_t), so UTC; checked on the sample
  // against DriverTimeStamp of the same file.
  LinkDate: 'utc',
  // Date text with no zone; no source states the clock.
  InstallDate: 'none',
  MsiInstallDate: 'none',
  DriverLastWriteTime: 'none',
  Date: 'none',
  DriverVerDate: 'none',
  FirstInstallDate: 'none',
};

/** Leading value columns per category, in a readable order; other values follow as found. */
const LEAD: Record<string, string[]> = {
  InventoryApplicationFile: ['LowerCaseLongPath', 'Name', 'OriginalFileName', 'Publisher', 'Version', 'BinFileVersion', 'ProductName', 'ProductVersion', 'BinProductVersion', 'BinaryType', 'LinkDate', 'Size', 'Language', 'IsOsComponent', 'Usn', 'ProgramId', 'FileId'],
  InventoryApplication: ['Name', 'Version', 'Publisher', 'InstallDate', 'MsiInstallDate', 'Source', 'RootDirPath', 'UninstallString', 'RegistryKeyPath', 'Language', 'HiddenArp', 'ProgramId', 'ProgramInstanceId'],
  InventoryApplicationShortcut: ['ShortcutPath', 'ShortcutTargetPath', 'ShortcutAumid', 'ShortcutProgramId'],
  InventoryDriverBinary: ['DriverName', 'DriverTimeStamp', 'DriverLastWriteTime', 'DriverVersion', 'DriverCompany', 'Product', 'ProductVersion', 'DriverSigned', 'DriverInBox', 'DriverIsKernelMode', 'Service', 'Inf', 'DriverPackageStrongName', 'DriverId'],
  InventoryDriverPackage: ['Inf', 'Provider', 'Class', 'Date', 'Version', 'Directory', 'DriverInBox', 'SYSFILE', 'Hwids'],
  InventoryDevicePnp: ['Description', 'Manufacturer', 'Model', 'Class', 'Enumerator', 'InstallDate', 'FirstInstallDate', 'DriverName', 'DriverVerDate', 'DriverVerVersion', 'Provider', 'Inf', 'Service', 'HWID', 'ParentId', 'ContainerId'],
  InventoryDeviceContainer: ['FriendlyName', 'ModelName', 'Manufacturer', 'PrimaryCategory', 'Categories', 'IsConnected', 'IsActive', 'IsPaired', 'IsNetworked', 'IsMachineContainer'],
};

const CATS: { id: CatId; name: string; keyName: string; description: string }[] = [
  { id: 'assoc', name: 'Associated file entries', keyName: 'InventoryApplicationFile', description: 'Files whose ProgramId matches a program entry' },
  { id: 'unassoc', name: 'Unassociated file entries', keyName: 'InventoryApplicationFile', description: 'Files whose ProgramId matches no program entry' },
  { id: 'programs', name: 'Program entries', keyName: 'InventoryApplication', description: 'Installed programs and app packages' },
  { id: 'shortcuts', name: 'Shortcuts', keyName: 'InventoryApplicationShortcut', description: 'Start menu and desktop shortcuts' },
  { id: 'driverBinaries', name: 'Driver binaries', keyName: 'InventoryDriverBinary', description: 'Driver files (.sys and others)' },
  { id: 'driverPackages', name: 'Driver packages', keyName: 'InventoryDriverPackage', description: 'Driver packages in the driver store' },
  { id: 'devicePnps', name: 'Device PnPs', keyName: 'InventoryDevicePnp', description: 'Plug and Play devices' },
  { id: 'deviceContainers', name: 'Device containers', keyName: 'InventoryDeviceContainer', description: 'Devices as shown to the user (printers, Bluetooth, monitors…)' },
];

/** Keys AmcacheParser parses; everything else under Root goes to "Other keys". */
const MAIN_KEYS = new Set(CATS.map((c) => c.keyName));

/** Value text exactly as stored (numbers in decimal, binary as hex). */
export function valueText(v: RegValue): string {
  const d = decodeValue(v.type, v.data());
  return v.type === 7 ? d.display : d.full;
}

function valueName(v: RegValue): string {
  return v.name === '' ? '(default)' : v.name;
}

const KEY_TIME = 'Key last write (UTC)';

export class AmcacheModel {
  readonly categories: AmCategory[] = [];
  readonly root?: RegKey;
  readonly programsById = new Map<string, AmRow>();
  readonly filesByProgram = new Map<string, AmRow[]>();
  /** Root key names in the hive, with whether this tool shows them as a main category. */
  readonly rootKeys: { name: string; subkeys: number; values: number; main: boolean }[] = [];
  readonly format: 'new' | 'old' | 'unknown';

  private constructor(readonly hive: Hive) {
    const top = hive.root();
    this.root = top.subkey('Root');
    const r = this.root;
    this.format = r?.subkey('InventoryApplicationFile') ? 'new' : r?.subkey('File') || r?.subkey('Programs') ? 'old' : 'unknown';
    if (r) for (const k of r.subkeys()) this.rootKeys.push({ name: k.name, subkeys: k.subkeyCount, values: k.valueCount, main: MAIN_KEYS.has(k.name) });
  }

  static async open(bytes: Uint8Array, progress?: (msg: string, f: number) => void | Promise<void>): Promise<AmcacheModel> {
    const m = new AmcacheModel(new Hive(bytes));
    if (!m.root) throw new Error('This hive has no Root key, so it is not an Amcache.hve file.');
    if (m.format === 'old') throw new Error('This Amcache.hve uses the older format (Root\\File and Root\\Programs, Windows 8 to Windows 10 1511). ForensicChef reads the newer Inventory format only, for now. The Registry tool can still browse it.');
    if (m.format === 'unknown') throw new Error('No Inventory keys were found under Root, so this does not look like an Amcache.hve file.');
    const steps = ['InventoryApplication', 'InventoryApplicationFile', 'InventoryApplicationShortcut', 'InventoryDriverBinary', 'InventoryDriverPackage', 'InventoryDevicePnp', 'InventoryDeviceContainer'];
    const read = new Map<string, AmRow[]>();
    for (let i = 0; i < steps.length; i++) {
      const name = steps[i];
      await progress?.(`Reading ${name}…`, i / (steps.length + 1));
      const k = m.root!.subkey(name);
      read.set(name, k ? k.subkeys().map((s) => m.rowFor(s, name)) : []);
    }
    // Keys left in old hbins after the declared end of the hive are included
    // like live keys, as AmcacheParser does (john's choice, 2026-11-28).
    for (const { row, parent } of m.leftoverRows()) {
      const list = read.get(parent);
      if (list) { list.push(row); m.leftoverCount++; }
    }
    await progress?.('Linking files to programs…', steps.length / (steps.length + 1));
    m.build(read);
    return m;
  }

  private rowFor(k: RegKey, keyName: string): AmRow {
    const cells: Record<string, string> = { '@key': k.name, '@lw': filetimeToString(k.lastWritten) };
    for (const v of k.values()) cells[valueName(v)] = valueText(v);
    if (keyName === 'InventoryApplicationFile') {
      const fid = cells.FileId ?? '';
      // FileId is stored as "0000" followed by the SHA-1 (40 hex characters).
      cells['@sha1'] = /^0000[0-9a-f]{40}$/i.test(fid) ? fid.slice(4) : '';
      const m = /\.([^.\\]+)$/.exec(cells.LowerCaseLongPath || cells.Name || '');
      cells['@ext'] = m ? `.${m[1].toLowerCase()}` : '';
    }
    if (keyName === 'InventoryDriverBinary' && /^\d+$/.test(cells.DriverTimeStamp ?? '')) {
      cells['@dts'] = unixToString(Number(cells.DriverTimeStamp));
    }
    return { key: k, cells };
  }

  private build(read: Map<string, AmRow[]>) {
    const programs = read.get('InventoryApplication') ?? [];
    for (const p of programs) this.programsById.set(p.key.name, p);
    const files = read.get('InventoryApplicationFile') ?? [];
    for (const f of files) {
      const pid = f.cells.ProgramId ?? '';
      const p = this.programsById.get(pid);
      f.cells['@program'] = p ? p.cells.Name ?? '' : '';
      if (p) {
        const list = this.filesByProgram.get(pid) ?? [];
        list.push(f);
        this.filesByProgram.set(pid, list);
      }
    }
    for (const p of programs) p.cells['@files'] = String(this.filesByProgram.get(p.key.name)?.length ?? 0);
    const containers = new Map((read.get('InventoryDeviceContainer') ?? []).map((c) => [c.key.name.toLowerCase(), c]));
    for (const d of read.get('InventoryDevicePnp') ?? []) {
      const c = containers.get((d.cells.ContainerId ?? '').toLowerCase());
      d.cells['@container'] = c ? c.cells.FriendlyName || c.cells.ModelName || '' : '';
    }

    for (const c of CATS) {
      let rows = read.get(c.keyName) ?? [];
      if (c.id === 'assoc') rows = rows.filter((r) => this.programsById.has(r.cells.ProgramId ?? ''));
      if (c.id === 'unassoc') rows = rows.filter((r) => !this.programsById.has(r.cells.ProgramId ?? ''));
      this.categories.push({ ...c, rows, columns: this.columnsFor(c.keyName, rows), notes: this.notesFor(c.id) });
    }
    this.categories.push(this.otherKeys());
  }

  /** Bytes in the file after the end the hive header declares. */
  get tailBytes(): number {
    return Math.max(0, this.hive.r.length - this.hive.declaredEnd);
  }

  /** Number of keys read from after the declared end of the hive. */
  leftoverCount = 0;

  /**
   * Keys in hbins left in the file after the declared end of the hive (from
   * when the hive was bigger), with the name of their parent key.
   */
  private leftoverRows(): { row: AmRow; parent: string }[] {
    const out: { row: AmRow; parent: string }[] = [];
    if (this.tailBytes < 4096) return out;
    const whole = new Hive(this.hive.r.bytes, true);
    for (const c of whole.cells()) {
      if (c.abs < this.hive.declaredEnd || whole.r.ascii(c.abs + 4, 2) !== 'nk') continue;
      const k = whole.keyAt(c.rel, true);
      const parent = k && this.hive.keyAt(k.parentOffset);
      if (!k || !parent) continue;
      const row = this.rowFor(k, parent.name);
      // A leftover value's data cell may since have been reused for other data.
      // Text that is clearly not text is shown as hex instead of as garbled characters.
      for (const v of k.values()) {
        const n = valueName(v);
        if ((v.type === 1 || v.type === 2) && /[\u0000-\u001f\uffff\ufffd]/.test(row.cells[n] ?? '')) {
          row.cells[n] = `hex: ${Array.from(v.data(), (x) => x.toString(16).padStart(2, '0')).join(' ')}`;
        }
      }
      out.push({ row, parent: parent.name });
    }
    return out;
  }

  private columnsFor(keyName: string, rows: AmRow[]): Column[] {
    const cols: Column[] = [{ key: '@lw', label: KEY_TIME, mono: true }];
    const added: Column[] = [];
    if (keyName === 'InventoryApplicationFile') added.push({ key: '@program', label: 'Program' }, { key: '@sha1', label: 'SHA-1', mono: true }, { key: '@ext', label: 'Extension' });
    if (keyName === 'InventoryDevicePnp') added.push({ key: '@container', label: 'Device container' });
    if (keyName === 'InventoryApplication') added.push({ key: '@files', label: 'Files' });
    const lead = LEAD[keyName] ?? [];
    const seen = new Set<string>();
    for (const r of rows) for (const n of Object.keys(r.cells)) if (!n.startsWith('@')) seen.add(n);
    // The key name holds the path for driver binaries and the device id for PnP devices.
    const keyFirst = ['InventoryDriverBinary', 'InventoryDevicePnp', 'InventoryDriverPackage', 'InventoryDeviceContainer'].includes(keyName);
    if (keyFirst) cols.push({ key: '@key', label: 'Key name', mono: true });
    cols.push(...added);
    for (const n of lead) {
      if (!seen.has(n)) continue;
      cols.push({ key: n, label: n, tz: VALUE_TZ[n], mono: /Path|Id$|FileId|Hwids|HWID/.test(n) });
      if (n === 'DriverTimeStamp') cols.push({ key: '@dts', label: 'DriverTimeStamp as date', tz: 'utc', mono: true });
      seen.delete(n);
    }
    const rest = [...seen].filter((n) => n !== '(default)').sort((a, b) => a.localeCompare(b));
    for (const n of rest) cols.push({ key: n, label: n, tz: VALUE_TZ[n] });
    if (seen.has('(default)')) cols.push({ key: '(default)', label: '(default)' });
    if (!keyFirst) cols.push({ key: '@key', label: 'Key name', mono: true });
    return cols;
  }

  private notesFor(id: CatId): string[] {
    switch (id) {
      case 'assoc':
      case 'unassoc':
        return [
          'Program, SHA-1 and Extension are added by ForensicChef: Program is the Name of the program entry with the same ProgramId, SHA-1 is FileId without its leading "0000", Extension is taken from the path. The stored values are also shown.',
          'Many entries hold only ProgramId and FileId, with no path. They are listed as stored.',
          'As in AmcacheParser, this list also includes old keys found in the file after the point where the hive header says the hive ends (see Hive information). Some of their values may have been overwritten; unreadable text is shown as "hex: …".',
          'LinkDate is the PE header time of the file, written by Windows as text. It can be set to anything by whoever builds the file, and Windows\' own files carry a hash there instead of a time.',
        ];
      case 'programs':
        return ['Files is added by ForensicChef: the number of file entries with this ProgramId. Click a row to open them.'];
      case 'driverBinaries':
        return [
          'DriverTimeStamp is stored as seconds since 1970-01-01 (the PE header time). "DriverTimeStamp as date" is that number written as a UTC date by ForensicChef.',
          'Windows\' own files are built with a hash in that PE header field instead of a time, so their dates (for example in 2069) say nothing about when they were built.',
        ];
      case 'devicePnps':
        return ['Device container is added by ForensicChef: the FriendlyName (or ModelName) of the device container whose key matches ContainerId.'];
      default:
        return [];
    }
  }

  /** Every key under Root that AmcacheParser does not parse, one row per value. */
  private otherKeys(): AmCategory {
    const rows: AmRow[] = [];
    const walk = (k: RegKey, path: string, depth: number) => {
      const vals = k.values();
      if (!vals.length) rows.push({ key: k, cells: { '@lw': filetimeToString(k.lastWritten), path, name: '', type: '', data: '' } });
      for (const v of vals) {
        const data = valueText(v);
        // QWORD values named like times (lastFullSync, LastScanTime, …) hold FILETIMEs.
        const ft = v.type === 11 && /(time|sync|date)$/i.test(v.name) && BigInt(data) > 0x01a8e79fe1d58000n ? filetimeToString(BigInt(data)) : '';
        rows.push({ key: k, cells: { '@lw': filetimeToString(k.lastWritten), path, name: valueName(v), type: typeName(v.type), data, '@ft': ft } });
      }
      if (depth < 6 && !MAIN_KEYS.has(k.name)) for (const s of k.subkeys()) walk(s, `${path}\\${s.name}`, depth + 1);
    };
    // Other keys in full; for the category keys, only the values stored on the key itself.
    for (const k of this.root!.subkeys()) walk(k, k.name, 0);
    return {
      id: 'other',
      name: 'Other keys',
      keyName: 'Root',
      description: 'Keys under Root that AmcacheParser does not parse, and the values on the category keys themselves',
      columns: [
        { key: 'path', label: 'Key', mono: true },
        { key: '@lw', label: KEY_TIME, mono: true },
        { key: 'name', label: 'Value' },
        { key: 'type', label: 'Type' },
        { key: 'data', label: 'Data', mono: true },
        { key: '@ft', label: 'Data as FILETIME', tz: 'utc', mono: true },
      ],
      rows,
      notes: [
        'These keys are little documented. Values are shown as stored and are not interpreted. Numbers are decimal.',
        'For the category keys (InventoryApplicationFile and the others with their own category) only the values stored on the key itself are listed here, such as OsVersion and LastScanTime.',
        '"Data as FILETIME" is added by ForensicChef for QWORD values whose name ends in Time, Sync or Date: the number read as a Windows FILETIME, which is UTC.',
      ],
    };
  }

  category(id: CatId): AmCategory | undefined {
    return this.categories.find((c) => c.id === id);
  }

  /** Cells for display (a plain record so the UI can filter and sort). */
  toRow(r: AmRow, i: number): Row {
    return { key: `${r.key.offset}:${i}`, cells: r.cells };
  }
}
