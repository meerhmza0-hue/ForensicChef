import type { Row } from '../../../core/plugin';
import { filetimeToString, unixToString } from '../../../core/time';
import { lastWrite, notFound, num, row, str, table, type BookmarkDef } from './util';
import { RUN_COLUMNS, runKeyRows, runNotes } from './ntuser';

const installed: BookmarkDef = {
  id: 'software.installed',
  section: 'Installed software',
  group: 'SOFTWARE',
  label: 'Installed programs',
  description: 'Programs listed under Uninstall, for 64-bit and 32-bit views.',
  run(ctx) {
    const rows: Row[] = [];
    const sources: [string, string][] = [
      ['Microsoft\\Windows\\CurrentVersion\\Uninstall', '64-bit / native'],
      ['WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall', '32-bit'],
    ];
    for (const [path, arch] of sources) {
      const k = ctx.hive.get(path);
      if (!k) continue;
      for (const app of k.subkeys()) {
        const d = str(app, 'InstallDate');
        const date = /^\d{8}$/.test(d) ? `${d.slice(0, 4)}-${d.slice(4, 6)}-${d.slice(6, 8)}` : d;
        rows.push(
          row(ctx, app, `${app.offset}`, {
            name: str(app, 'DisplayName') || app.name,
            version: str(app, 'DisplayVersion'),
            publisher: str(app, 'Publisher'),
            installDate: date,
            location: str(app, 'InstallLocation'),
            arch,
            keyName: app.name,
            lastWrite: lastWrite(app),
          }),
        );
      }
    }
    rows.sort((a, b) => a.cells.name.localeCompare(b.cells.name));
    return table(
      'Installed programs',
      [
        { key: 'name', label: 'Name' },
        { key: 'version', label: 'Version' },
        { key: 'publisher', label: 'Publisher' },
        { key: 'installDate', label: 'Install date (no time zone)' },
        { key: 'location', label: 'Install location', mono: true },
        { key: 'arch', label: 'View' },
        { key: 'keyName', label: 'Key', mono: true },
        { key: 'lastWrite', label: 'Key last write (UTC)', mono: true },
      ],
      rows,
      ['Install date is the date text the installer recorded (YYYYMMDD). It has no time and no time zone, and is often missing.'],
    );
  },
};

const runKeys: BookmarkDef = {
  id: 'software.run',
  section: 'Persistence',
  group: 'SOFTWARE',
  label: 'Run keys',
  description: 'Programs set to start for every user.',
  run(ctx) {
    const base = 'Microsoft\\Windows\\CurrentVersion';
    const { rows, found } = runKeyRows(ctx, [
      `${base}\\Run`,
      `${base}\\RunOnce`,
      `${base}\\Policies\\Explorer\\Run`,
      `WOW6432Node\\${base}\\Run`,
      `WOW6432Node\\${base}\\RunOnce`,
    ]);
    return table('Run keys (machine)', RUN_COLUMNS, rows, runNotes(rows, found));
  },
};

const osVersion: BookmarkDef = {
  id: 'software.osversion',
  section: 'System information',
  group: 'SOFTWARE',
  label: 'Windows version',
  description: 'Product name, build, install date and registered owner.',
  run(ctx) {
    const path = 'Microsoft\\Windows NT\\CurrentVersion';
    const k = ctx.hive.get(path);
    if (!k) return notFound('Windows version', path);
    const rows: Row[] = [];
    const add = (property: string, value: string, valueName: string) => {
      if (value) rows.push(row(ctx, k, valueName, { property, value }, valueName));
    };
    add('Product name', str(k, 'ProductName'), 'ProductName');
    add('Edition', str(k, 'EditionID'), 'EditionID');
    add('Display version', str(k, 'DisplayVersion'), 'DisplayVersion');
    add('Release ID', str(k, 'ReleaseId'), 'ReleaseId');
    add('Current version', str(k, 'CurrentVersion'), 'CurrentVersion');
    add('Build', str(k, 'CurrentBuild') || str(k, 'CurrentBuildNumber'), 'CurrentBuild');
    const ubr = num(k, 'UBR');
    if (ubr !== undefined) add('Update build revision (UBR)', String(ubr), 'UBR');
    add('Build lab', str(k, 'BuildLabEx') || str(k, 'BuildLab'), 'BuildLabEx');
    add('Service pack (CSDVersion)', str(k, 'CSDVersion'), 'CSDVersion');
    const installDate = num(k, 'InstallDate');
    if (installDate) add('Install date (UTC)', unixToString(installDate), 'InstallDate');
    const it = k.value('InstallTime');
    if (it && it.data().length >= 8) {
      const d = it.data();
      add('Install time (UTC)', filetimeToString(new DataView(d.buffer, d.byteOffset, 8).getBigUint64(0, true)), 'InstallTime');
    }
    add('Registered owner', str(k, 'RegisteredOwner'), 'RegisteredOwner');
    add('Registered organization', str(k, 'RegisteredOrganization'), 'RegisteredOrganization');
    add('Product ID', str(k, 'ProductId'), 'ProductId');
    add('System root', str(k, 'SystemRoot'), 'SystemRoot');
    const build = parseInt(str(k, 'CurrentBuild') || str(k, 'CurrentBuildNumber'), 10);
    const notes = [`Key last write (UTC) ${lastWrite(k)}.`];
    if (build >= 22000 && /Windows 10/.test(str(k, 'ProductName'))) {
      notes.push('Build 22000 or later is Windows 11, even though ProductName still says "Windows 10".');
    }
    return table(
      'Windows version',
      [
        { key: 'property', label: 'Property' },
        { key: 'value', label: 'Value' },
      ],
      rows,
      notes,
      path,
    );
  },
};

export const SOFTWARE_BOOKMARKS: BookmarkDef[] = [installed, runKeys, osVersion];
