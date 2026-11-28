/**
 * Optional pairing with a SOFTWARE hive from the same computer. It only adds
 * names next to ids: user names from ProfileList and SRUM extension names.
 * Nothing in the SRUM data is changed.
 */
import { Hive } from '../registry/hive';
import { regString } from '../registry/values';
import type { Pairing, SrumModel } from './model';

export function pairSoftware(model: SrumModel, hive: Hive, fileName: string): Pairing {
  const profiles = new Map<string, string>();
  const pl = hive.get('Microsoft\\Windows NT\\CurrentVersion\\ProfileList');
  for (const k of pl?.subkeys() ?? []) {
    const v = k.value('ProfileImagePath');
    if (v) profiles.set(k.name.toUpperCase(), regString(v.data()));
  }
  const extensions = new Map<string, string>();
  const ex = hive.get('Microsoft\\Windows NT\\CurrentVersion\\SRUM\\Extensions');
  for (const k of ex?.subkeys() ?? []) {
    const dll = k.value('(default)') ?? k.values().find((v) => v.name === '') ?? k.value('DllName');
    extensions.set(k.name.toUpperCase(), dll ? regString(dll.data()) : '');
  }
  let matched = 0;
  for (const sid of model.sidsSeen()) if (profiles.has(sid.toUpperCase())) matched++;
  // Keys in the map are upper case; SRUM SIDs are compared the same way.
  const byUpper = new Map<string, string>();
  for (const sid of model.sidsSeen()) {
    const p = profiles.get(sid.toUpperCase());
    if (p) byUpper.set(sid, p);
  }
  for (const [k, v] of profiles) if (!byUpper.has(k)) byUpper.set(k, v);
  return { profiles: byUpper, extensions, matchedSids: matched, fileName };
}
