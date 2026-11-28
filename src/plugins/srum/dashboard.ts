/**
 * Numbers for the SRUM Dashboard tab. Everything here is counted or added
 * up from the stored rows; nothing is estimated. Days are UTC days of the
 * stored TimeStamp.
 */
import { IF_TYPES } from './tables';
import { oleToString, type AppSummary, type SrumModel, type SrumTable } from './model';

export const GUID = {
  resource: '{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}',
  network: '{973F5D5C-1D90-4944-BE8E-24B94231A174}',
  connection: '{DD6636C4-8929-4683-974E-22C046A43763}',
};

export function tableByGuid(m: SrumModel, guid: string): SrumTable | undefined {
  return m.tables.find((t) => t.known?.guid === guid);
}

function n(v: unknown): number {
  if (typeof v === 'number') return v;
  if (typeof v === 'bigint') return Number(v);
  return 0;
}

export interface CpuDay {
  day: string;
  cycles: number;
  /** Top apps that day: [appId, cycles]. */
  top: [number, number][];
}

/** Foreground + background CPU cycle time per UTC day, from App Resource Usage. */
export function cpuPerDay(m: SrumModel): CpuDay[] {
  const t = tableByGuid(m, GUID.resource);
  if (!t) return [];
  const fg = t.ese.column('ForegroundCycleTime');
  const bg = t.ese.column('BackgroundCycleTime');
  if (!fg && !bg) return [];
  const days = new Map<string, { cycles: number; apps: Map<number, number> }>();
  for (const r of t.rows) {
    if (Number.isNaN(r.ts)) continue;
    const day = oleToString(r.ts).slice(0, 10);
    if (!day) continue;
    const c = (fg ? n(r.rec.get(fg.id)) : 0) + (bg ? n(r.rec.get(bg.id)) : 0);
    let d = days.get(day);
    if (!d) days.set(day, (d = { cycles: 0, apps: new Map() }));
    d.cycles += c;
    d.apps.set(r.appId, (d.apps.get(r.appId) ?? 0) + c);
  }
  // Fill missing days between first and last with zero so gaps show.
  const keys = [...days.keys()].sort();
  const out: CpuDay[] = [];
  if (!keys.length) return out;
  const start = Date.parse(keys[0] + 'T00:00:00Z');
  const end = Date.parse(keys[keys.length - 1] + 'T00:00:00Z');
  for (let ms = start; ms <= end; ms += 86400000) {
    const day = new Date(ms).toISOString().slice(0, 10);
    const d = days.get(day);
    out.push({ day, cycles: d?.cycles ?? 0, top: d ? [...d.apps].sort((a, b) => b[1] - a[1]).slice(0, 5) : [] });
  }
  return out;
}

export interface NetworkUse {
  luid: bigint;
  ifType: string;
  profileId: number;
  rows: number;
  connectedSeconds: number;
  lastStart: bigint;
}

/** Network Connection rows grouped by interface and profile. */
export function networksUsed(m: SrumModel): NetworkUse[] {
  const t = tableByGuid(m, GUID.connection);
  if (!t) return [];
  const cl = t.ese.column('InterfaceLuid');
  const cp = t.ese.column('L2ProfileId');
  const cc = t.ese.column('ConnectedTime');
  const cs = t.ese.column('ConnectStartTime');
  const map = new Map<string, NetworkUse>();
  for (const r of t.rows) {
    const luidV = cl ? r.rec.get(cl.id) : null;
    const luid = typeof luidV === 'bigint' ? BigInt.asUintN(64, luidV) : 0n;
    const pid = cp ? n(r.rec.get(cp.id)) : 0;
    const k = `${luid}|${pid}`;
    let u = map.get(k);
    if (!u) {
      const ift = Number(luid >> 48n);
      map.set(k, (u = { luid, ifType: luid === 0n ? '' : IF_TYPES[ift] ?? `Interface type ${ift}`, profileId: pid, rows: 0, connectedSeconds: 0, lastStart: 0n }));
    }
    u.rows++;
    u.connectedSeconds += cc ? n(r.rec.get(cc.id)) : 0;
    const s = cs ? r.rec.get(cs.id) : null;
    if (typeof s === 'bigint' && s > u.lastStart) u.lastStart = s;
  }
  return [...map.values()].sort((a, b) => b.connectedSeconds - a.connectedSeconds);
}

/**
 * Program and service names of common remote access and VPN tools. A match
 * is on the name only: it says the name was seen, not what the program did.
 */
export const REMOTE_VPN_NAMES: [RegExp, string][] = [
  [/anydesk/i, 'AnyDesk'],
  [/teamviewer|\btv_w(32|64)\.exe/i, 'TeamViewer'],
  [/rustdesk/i, 'RustDesk'],
  [/tvnserver|winvnc|vncviewer|vncserver|tightvnc|ultravnc|realvnc/i, 'VNC'],
  [/logmein|lmiguardian/i, 'LogMeIn'],
  [/screenconnect|connectwisecontrol/i, 'ScreenConnect'],
  [/splashtop|srserver\.exe|srmanager/i, 'Splashtop'],
  [/ammyy/i, 'Ammyy Admin'],
  [/radmin|rserver3/i, 'Radmin'],
  [/\\mstsc\.exe|^mstsc\.exe/i, 'Remote Desktop client (mstsc)'],
  [/\\msra\.exe|^msra\.exe/i, 'Remote Assistance (msra)'],
  [/quickassist/i, 'Quick Assist'],
  [/remoting_host|chromoting/i, 'Chrome Remote Desktop'],
  [/parsecd|\\parsec\.exe/i, 'Parsec'],
  [/supremo/i, 'Supremo'],
  [/dwagent|dwservice/i, 'DWService'],
  [/zohoassist|zaservice/i, 'Zoho Assist'],
  [/bomgar|beyondtrust/i, 'BeyondTrust'],
  [/gotoassist|g2ax/i, 'GoTo Assist'],
  [/atera/i, 'Atera'],
  [/meshagent/i, 'MeshCentral'],
  [/openvpn/i, 'OpenVPN'],
  [/wireguard/i, 'WireGuard'],
  [/protonvpn/i, 'Proton VPN'],
  [/nordvpn/i, 'NordVPN'],
  [/expressvpn/i, 'ExpressVPN'],
  [/forticlient|fortitray|fortissl/i, 'FortiClient'],
  [/pangps|pangpa|globalprotect/i, 'GlobalProtect'],
  [/vpnagent|vpnui\.exe|anyconnect|csc_ui/i, 'Cisco AnyConnect / Secure Client'],
  [/pulsesecure|ivanti secure access/i, 'Pulse / Ivanti Secure'],
  [/tailscale/i, 'Tailscale'],
  [/zerotier/i, 'ZeroTier'],
  [/ngrok/i, 'ngrok'],
  [/surfshark/i, 'Surfshark'],
  [/windscribe/i, 'Windscribe'],
  [/hotspotshield|hsscp/i, 'Hotspot Shield'],
  [/cyberghost/i, 'CyberGhost'],
  [/mullvad/i, 'Mullvad'],
  [/psiphon/i, 'Psiphon'],
  [/\\tor\.exe|^tor\.exe|torbrowser|tor browser/i, 'Tor'],
  [/hamachi/i, 'Hamachi'],
];

export interface RemoteHit {
  app: AppSummary;
  tool: string;
}

export function remoteAndVpn(m: SrumModel): RemoteHit[] {
  const out: RemoteHit[] = [];
  for (const a of m.apps()) {
    const text = a.info?.text ?? '';
    for (const [re, tool] of REMOTE_VPN_NAMES) {
      if (re.test(text)) {
        out.push({ app: a, tool });
        break;
      }
    }
  }
  return out.sort((x, y) => x.tool.localeCompare(y.tool) || y.app.last - x.app.last);
}

/** Apps whose earliest row is within the last `days` days of the data. */
export function firstSeenRecently(m: SrumModel, days = 7): AppSummary[] {
  const [, hi] = m.range();
  if (!Number.isFinite(hi)) return [];
  return m.apps().filter((a) => Number.isFinite(a.first) && a.first >= hi - days).sort((a, b) => b.first - a.first);
}
