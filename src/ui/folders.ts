/**
 * Turn a drop (or a folder-picker selection) into files named by their path inside
 * the dropped folder, e.g. "log/apt/history.log". Folders are walked recursively
 * with the File System Entry API; everything stays local.
 */
import { isJunk } from '../core/archive';

const withPath = (f: File, path: string) => (f.name === path ? f : new File([f], path, { lastModified: f.lastModified, type: f.type }));

function readAll(dir: FileSystemDirectoryEntry): Promise<FileSystemEntry[]> {
  const reader = dir.createReader();
  const out: FileSystemEntry[] = [];
  // readEntries returns at most ~100 entries per call; keep reading until it returns none.
  return new Promise((resolve, reject) => {
    const next = () => reader.readEntries((batch) => {
      if (!batch.length) return resolve(out);
      out.push(...batch);
      next();
    }, reject);
    next();
  });
}

async function walk(entry: FileSystemEntry, out: File[], skipped: { n: number }): Promise<void> {
  if (entry.isFile) {
    const f = await new Promise<File>((res, rej) => (entry as FileSystemFileEntry).file(res, rej));
    const path = entry.fullPath.replace(/^\/+/, '');
    if (isJunk(path, f.size)) skipped.n++;
    else out.push(withPath(f, path));
  } else if (entry.isDirectory) {
    for (const child of await readAll(entry as FileSystemDirectoryEntry)) await walk(child, out, skipped);
  }
}

/** True when the drop contains at least one folder (must be called during the drop event). */
export function dropEntries(dt: DataTransfer): FileSystemEntry[] | null {
  const entries = [...dt.items].map((i) => i.webkitGetAsEntry?.()).filter((e): e is FileSystemEntry => !!e);
  return entries.some((e) => e.isDirectory) ? entries : null;
}

export async function filesFromEntries(entries: FileSystemEntry[]): Promise<{ files: File[]; skipped: number }> {
  const files: File[] = [];
  const skipped = { n: 0 };
  for (const e of entries) await walk(e, files, skipped);
  return { files, skipped: skipped.n };
}

/** Files from <input webkitdirectory>, named by their relative path. */
export function filesFromPicker(list: FileList): { files: File[]; skipped: number } {
  const files: File[] = [];
  let skipped = 0;
  for (const f of list) {
    const path = f.webkitRelativePath || f.name;
    if (isJunk(path, f.size)) skipped++;
    else files.push(withPath(f, path));
  }
  return { files, skipped };
}
