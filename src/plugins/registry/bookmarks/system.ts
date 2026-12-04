import type { Row } from '../../../core/plugin';
import { guidAt, hex } from '../../../core/bytes';
import { unixToString } from '../../../core/time';
import type { RegKey } from '../hive';
import { regString } from '../values';
import {
  currentControlSet, filetimeValue, lastWrite, notFound, num, propertyTable, row, str, table,
  type BookmarkCtx, type BookmarkDef,
} from './util';

const DEVPROPS = '{83da6326-97a6-4088-9453-a1923f573b29}';

/** Install / connect / remove times stored as device properties. */
function deviceTimes(dev: RegKey) {
  const props = dev.subkey('Properties')?.subkey(DEVPROPS);
  const t = (id: string) => filetimeValue(props?.subkey(id)?.value(''));
  return { firstInstall: t('0064'), installDate: t('0065'), lastArrival: t('0066'), lastRemoval: t('0067') };
}

/** Decode a MountedDevices value's data. */
export function decodeMountedDevice(d: Uint8Array): { kind: string; detail: string } {
  if (d.length === 12) {
    const v = new DataView(d.buffer, d.byteOffset, 12);
    const sig = v.getUint32(0, true).toString(16).toUpperCase().padStart(8, '0');
    const off = v.getBigUint64(4, true);
    return { kind: 'MBR disk', detail: `Disk signature ${sig}, partition offset ${off}` };
  }
  if (d.length === 24 && String.fromCharCode(...d.subarray(0, 8)) === 'DMIO:ID:') {
    return { kind: 'GPT partition', detail: `Partition GUID ${guidAt(d, 8)}` };
  }
  if (d.length === 16) {
    const ascii = String.fromCharCode(...d);
    const m = /^(TrueCrypt|VeraCrypt)Volume([A-Z])$/.exec(ascii);
    if (m) return { kind: `${m[1]} volume`, detail: `"${ascii}" (a ${m[1]} volume mounted as ${m[2]}:; where the container is stored is not recorded here)` };
  }
  const s = regString(d);
  if (/^[\\_?#\w&.{}-]{6,}/.test(s) && /[#\\]/.test(s)) return { kind: 'Device path', detail: s };
  return { kind: 'Binary', detail: hex(d, 32) };
}

/**
 * MountedDevices names per device: "serial:<serial>" for USBSTOR device paths, and
 * "pip:<ParentIdPrefix>" for STORAGE#RemovableMedia#<ParentIdPrefix>&RM paths (thumb drives on older Windows).
 */
function mountedMap(ctx: BookmarkCtx): Map<string, string[]> {
  const map = new Map<string, string[]>();
  const md = ctx.hive.get('MountedDevices');
  if (!md) return map;
  const add = (k: string, name: string) => map.set(k, [...(map.get(k) || []), name]);
  for (const v of md.values()) {
    const s = regString(v.data());
    const name = v.name.replace(/^\\DosDevices\\/i, '').replace(/^\\\?\?\\/, '');
    const m = /USBSTOR#[^#]+#([^#]+)#/i.exec(s);
    if (m) add(`serial:${m[1].toUpperCase()}`, name);
    const p = /STORAGE#RemovableMedia#(.+?)&RM#/i.exec(s);
    if (p) add(`pip:${p[1].toUpperCase()}`, name);
  }
  return map;
}

/** Shown when no device has the last-arrival / last-removal properties (written by Windows 8 and later). */
function noArrivalNote(rows: Row[], what: string): string[] {
  if (!rows.length || rows.some((r) => r.cells.lastArrival || r.cells.lastRemoval)) return [];
  return [
    `No device here has the last-connected or last-removed properties (0066 / 0067), which Windows 8 and later write, so those columns are empty. On older systems Windows Registry Forensics (ch. 3, citing Rob Lee's tests) uses key last-write times instead: on Windows 7 the USBSTOR device key, on Vista the Enum\\USB device key, as an approximate last connection. The ${what} key last write is in its own column.`,
  ];
}

const usbstor: BookmarkDef = {
  id: 'system.usbstor',
  section: 'Devices',
  group: 'SYSTEM',
  label: 'USB storage (USBSTOR)',
  description: 'USB mass-storage devices with first install, last connected and last removed times.',
  run(ctx) {
    const ccs = currentControlSet(ctx.hive);
    const path = `${ccs}\\Enum\\USBSTOR`;
    const k = ctx.hive.get(path);
    if (!k) return notFound('USB storage', path);
    const mounted = mountedMap(ctx);
    const rows: Row[] = [];
    for (const cls of k.subkeys()) {
      const parts: Record<string, string> = {};
      for (const p of cls.name.split('&')) {
        const i = p.indexOf('_');
        if (i > 0) parts[p.slice(0, i).toLowerCase()] = p.slice(i + 1);
      }
      for (const dev of cls.subkeys()) {
        const t = deviceTimes(dev);
        const pip = str(dev, 'ParentIdPrefix');
        const mountedAs = [...(mounted.get(`serial:${dev.name.toUpperCase()}`) || []), ...(pip ? mounted.get(`pip:${pip.toUpperCase()}`) || [] : [])];
        rows.push(
          row(ctx, dev, `${dev.offset}`, {
            vendor: parts.ven || '',
            product: parts.prod || '',
            revision: parts.rev || '',
            serial: dev.name,
            friendly: str(dev, 'FriendlyName'),
            pip,
            mounted: mountedAs.join(', '),
            firstInstall: t.firstInstall,
            lastArrival: t.lastArrival,
            lastRemoval: t.lastRemoval,
            lastWrite: lastWrite(dev),
          }),
        );
      }
    }
    return table(
      'USB storage devices',
      [
        { key: 'vendor', label: 'Vendor' },
        { key: 'product', label: 'Product' },
        { key: 'revision', label: 'Rev' },
        { key: 'serial', label: 'Serial', mono: true },
        { key: 'friendly', label: 'Friendly name' },
        { key: 'pip', label: 'ParentIdPrefix', mono: true },
        { key: 'mounted', label: 'Mounted as' },
        { key: 'firstInstall', label: 'First install (UTC)', mono: true },
        { key: 'lastArrival', label: 'Last connected (UTC)', mono: true },
        { key: 'lastRemoval', label: 'Last removed (UTC)', mono: true },
        { key: 'lastWrite', label: 'Key last write (UTC)', mono: true },
      ],
      rows,
      [
        `Control set: ${ccs} (from Select\\Current).`,
        'A serial whose second character is "&" was made up by Windows because the device reported none.',
        'Times come from device properties 0064 (first install), 0066 (last arrival) and 0067 (last removal).',
        '"Mounted as" matches MountedDevices by serial, or by ParentIdPrefix for thumb drives. A drive letter is reused by the next device, so it shows only the last device mounted there.',
        ...noArrivalNote(rows, 'USBSTOR device'),
      ],
      path,
    );
  },
};

const usb: BookmarkDef = {
  id: 'system.usb',
  section: 'Devices',
  group: 'SYSTEM',
  label: 'USB devices',
  description: 'All USB devices (Enum\\USB) by vendor and product ID.',
  run(ctx) {
    const ccs = currentControlSet(ctx.hive);
    const path = `${ccs}\\Enum\\USB`;
    const k = ctx.hive.get(path);
    if (!k) return notFound('USB devices', path);
    const rows: Row[] = [];
    for (const id of k.subkeys()) {
      const vid = /VID_([0-9A-F]{4})/i.exec(id.name)?.[1] || '';
      const pid = /PID_([0-9A-F]{4})/i.exec(id.name)?.[1] || '';
      for (const dev of id.subkeys()) {
        const t = deviceTimes(dev);
        const desc = str(dev, 'DeviceDesc');
        const mfg = str(dev, 'Mfg');
        rows.push(
          row(ctx, dev, `${dev.offset}`, {
            vid,
            pid,
            serial: dev.name,
            description: desc.includes(';') ? desc.split(';').pop()! : desc,
            manufacturer: mfg.includes(';') ? mfg.split(';').pop()! : mfg,
            service: str(dev, 'Service'),
            firstInstall: t.firstInstall,
            lastArrival: t.lastArrival,
            lastRemoval: t.lastRemoval,
            lastWrite: lastWrite(dev),
          }),
        );
      }
    }
    return table(
      'USB devices',
      [
        { key: 'vid', label: 'VID', mono: true },
        { key: 'pid', label: 'PID', mono: true },
        { key: 'serial', label: 'Serial / instance', mono: true },
        { key: 'description', label: 'Description' },
        { key: 'manufacturer', label: 'Manufacturer' },
        { key: 'service', label: 'Service' },
        { key: 'firstInstall', label: 'First install (UTC)', mono: true },
        { key: 'lastArrival', label: 'Last connected (UTC)', mono: true },
        { key: 'lastRemoval', label: 'Last removed (UTC)', mono: true },
        { key: 'lastWrite', label: 'Key last write (UTC)', mono: true },
      ],
      rows,
      [`Control set: ${ccs}.`, ...noArrivalNote(rows, 'Enum\\USB device')],
      path,
    );
  },
};

const mountedDevices: BookmarkDef = {
  id: 'system.mounteddevices',
  section: 'Devices',
  group: 'SYSTEM',
  label: 'MountedDevices',
  description: 'Drive letters and volume GUIDs mapped to disks and devices.',
  run(ctx) {
    const k = ctx.hive.get('MountedDevices');
    if (!k) return notFound('MountedDevices', 'MountedDevices');
    const rows = k.values().map((v) => {
      const d = decodeMountedDevice(v.data());
      return row(ctx, k, v.name, { name: v.name, kind: d.kind, detail: d.detail }, v.name);
    });
    return table(
      'MountedDevices',
      [
        { key: 'name', label: 'Mount point', mono: true },
        { key: 'kind', label: 'Data type' },
        { key: 'detail', label: 'Decoded', mono: true },
      ],
      rows,
      [`Key last write (UTC) ${lastWrite(k)}.`],
      'MountedDevices',
    );
  },
};

const computerName: BookmarkDef = {
  id: 'system.computername',
  section: 'System information',
  group: 'SYSTEM',
  label: 'Computer name',
  description: 'The computer name and TCP/IP host name.',
  run(ctx) {
    const ccs = currentControlSet(ctx.hive);
    const rows: Row[] = [];
    const cn = ctx.hive.get(`${ccs}\\Control\\ComputerName\\ComputerName`);
    if (cn?.value('ComputerName')) rows.push(row(ctx, cn, 'cn', { property: 'ComputerName', value: str(cn, 'ComputerName'), source: cn.path }, 'ComputerName'));
    const tcp = ctx.hive.get(`${ccs}\\Services\\Tcpip\\Parameters`);
    for (const n of ['Hostname', 'Domain', 'NV Hostname', 'NV Domain']) {
      if (tcp?.value(n)) rows.push(row(ctx, tcp, n, { property: n, value: str(tcp, n), source: tcp.path }, n));
    }
    return table(
      'Computer name',
      [
        { key: 'property', label: 'Property' },
        { key: 'value', label: 'Value' },
        { key: 'source', label: 'Key', mono: true },
      ],
      rows,
      [`Control set: ${ccs}.`],
    );
  },
};

const timeZone: BookmarkDef = {
  id: 'system.timezone',
  section: 'System information',
  group: 'SYSTEM',
  label: 'Time zone',
  description: 'The configured time zone and its offsets from UTC.',
  run(ctx) {
    const ccs = currentControlSet(ctx.hive);
    const path = `${ccs}\\Control\\TimeZoneInformation`;
    const k = ctx.hive.get(path);
    if (!k) return notFound('Time zone', path);
    const t = propertyTable(ctx, 'Time zone', k, [
      ['TimeZoneKeyName', 'Time zone'],
      ['StandardName', 'Standard name'],
      ['DaylightName', 'Daylight name'],
      ['DynamicDaylightTimeDisabled', 'Automatic DST disabled'],
    ]);
    for (const [n, label] of [['Bias', 'Bias'], ['ActiveTimeBias', 'Active bias'], ['StandardBias', 'Standard bias'], ['DaylightBias', 'Daylight bias']]) {
      const raw = num(k, n);
      if (raw === undefined) continue;
      const minutes = raw | 0; // signed
      const offset = -minutes;
      const sign = offset >= 0 ? '+' : '-';
      const abs = Math.abs(offset);
      t.rows.push(
        row(ctx, k, n, {
          property: label,
          value: `${minutes} minutes (UTC${sign}${String(Math.floor(abs / 60)).padStart(2, '0')}:${String(abs % 60).padStart(2, '0')})`,
        }, n),
      );
    }
    t.notes = [`Control set: ${ccs}. Bias is minutes to add to local time to get UTC.`];
    return t;
  },
};

const network: BookmarkDef = {
  id: 'system.network',
  section: 'Network',
  group: 'SYSTEM',
  label: 'Network interfaces',
  description: 'TCP/IP settings per network interface, including DHCP leases.',
  run(ctx) {
    const ccs = currentControlSet(ctx.hive);
    const path = `${ccs}\\Services\\Tcpip\\Parameters\\Interfaces`;
    const k = ctx.hive.get(path);
    if (!k) return notFound('Network interfaces', path);
    const netClass = ctx.hive.get(`${ccs}\\Control\\Network\\{4D36E972-E325-11CE-BFC1-08002BE10318}`);
    const rows: Row[] = [];
    const add = (iface: RegKey, guid: string, sub: string) => {
      const dhcp = num(iface, 'EnableDHCP');
      const ip = str(iface, 'DhcpIPAddress') || str(iface, 'IPAddress');
      const name = str(netClass?.subkey(guid)?.subkey('Connection'), 'Name');
      const lease = num(iface, 'LeaseObtainedTime');
      const leaseEnd = num(iface, 'LeaseTerminatesTime');
      rows.push(
        row(ctx, iface, `${iface.offset}`, {
          guid: sub ? `${guid}\\${sub}` : guid,
          name,
          dhcp: dhcp === undefined ? '' : dhcp ? 'Yes' : 'No',
          ip,
          mask: str(iface, 'DhcpSubnetMask') || str(iface, 'SubnetMask'),
          gateway: str(iface, 'DhcpDefaultGateway') || str(iface, 'DefaultGateway'),
          dhcpServer: str(iface, 'DhcpServer'),
          dns: str(iface, 'NameServer') || str(iface, 'DhcpNameServer'),
          domain: str(iface, 'Domain') || str(iface, 'DhcpDomain'),
          leaseObtained: lease ? unixToString(lease) : '',
          leaseEnds: leaseEnd ? unixToString(leaseEnd) : '',
          lastWrite: lastWrite(iface),
        }),
      );
    };
    for (const iface of k.subkeys()) {
      add(iface, iface.name, '');
      for (const sub of iface.subkeys()) add(sub, iface.name, sub.name);
    }
    return table(
      'Network interfaces',
      [
        { key: 'guid', label: 'Interface', mono: true },
        { key: 'name', label: 'Connection name' },
        { key: 'dhcp', label: 'DHCP' },
        { key: 'ip', label: 'IP address', mono: true },
        { key: 'mask', label: 'Subnet mask', mono: true },
        { key: 'gateway', label: 'Gateway', mono: true },
        { key: 'dhcpServer', label: 'DHCP server', mono: true },
        { key: 'dns', label: 'DNS servers', mono: true },
        { key: 'domain', label: 'Domain' },
        { key: 'leaseObtained', label: 'Lease obtained (UTC)', mono: true },
        { key: 'leaseEnds', label: 'Lease ends (UTC)', mono: true },
        { key: 'lastWrite', label: 'Key last write (UTC)', mono: true },
      ],
      rows,
      [`Control set: ${ccs}. Sub-rows (GUID\\name) are per-network history kept by newer Windows versions.`],
      path,
    );
  },
};

export const SYSTEM_BOOKMARKS: BookmarkDef[] = [usbstor, usb, mountedDevices, computerName, timeZone, network];
