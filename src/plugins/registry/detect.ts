import type { Hive } from './hive';

export type HiveKind = 'SAM' | 'SYSTEM' | 'SOFTWARE' | 'NTUSER' | 'SECURITY' | 'USRCLASS' | 'AMCACHE' | 'DEFAULT' | 'OTHER';

const BY_NAME: [RegExp, HiveKind][] = [
  [/^ntuser\.dat$/i, 'NTUSER'],
  [/^usrclass\.dat$/i, 'USRCLASS'],
  [/^amcache\.hve$/i, 'AMCACHE'],
  [/^sam$/i, 'SAM'],
  [/^system$/i, 'SYSTEM'],
  [/^software$/i, 'SOFTWARE'],
  [/^security$/i, 'SECURITY'],
  [/^default$/i, 'DEFAULT'],
];

/** Work out which hive this is from its file name, embedded name, then contents. */
export function detectHiveKind(fileName: string, hive: Hive): HiveKind {
  for (const [re, kind] of BY_NAME) if (re.test(fileName)) return kind;
  const embedded = hive.base.fileName.split('\\').pop() || '';
  for (const [re, kind] of BY_NAME) if (re.test(embedded)) return kind;
  try {
    const root = hive.root();
    const has = (n: string) => !!root.subkey(n);
    if (has('Select') && (has('ControlSet001') || has('ControlSet002'))) return 'SYSTEM';
    if (has('SAM') && hive.get('SAM\\Domains')) return 'SAM';
    if (has('Policy') && has('RXACT')) return 'SECURITY';
    if (has('Microsoft') && has('Classes')) return 'SOFTWARE';
    if (has('Software') && (has('Environment') || has('Control Panel'))) return 'NTUSER';
    if (has('Root') && hive.get('Root\\InventoryApplicationFile')) return 'AMCACHE';
  } catch {
    /* fall through */
  }
  return 'OTHER';
}
