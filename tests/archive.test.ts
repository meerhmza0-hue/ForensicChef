import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { isTar, isZip, readArchive, untar } from '../src/core/archive';
import { unwrap } from '../src/core/decompress';
import { baseName } from '../src/parsers';
import { groupRotated } from '../src/views/rotation';

const fx = (n: string) => new Uint8Array(readFileSync(new URL(`./fixtures/${n}`, import.meta.url)));
const LONG = 'var/log/' + 'deeply/'.repeat(20) + 'auth.log';
const EXPECTED = ['var/log/auth.log', 'var/log/auth.log.1.gz', 'var/log/syslog', 'var/log/apt/history.log', 'var/log/wtmp', LONG];
const MTIME = 1732000000 * 1000;

async function open(name: string) {
  const { data, chain } = await unwrap(fx(`archive/${name}`));
  const a = await readArchive(data);
  if (!a) throw new Error(`${name} not recognised as an archive`);
  return { a, chain };
}

describe('archives', () => {
  for (const [name, chain] of [['gnu.tar', []], ['pax.tar.gz', ['gzip']], ['ustar.tar.xz', ['xz']]] as const) {
    it(`reads ${name}`, async () => {
      const { a, chain: got } = await open(name);
      expect(got).toEqual(chain);
      expect(a.kind).toBe('tar');
      expect(a.entries.map((e) => e.path)).toEqual(EXPECTED);
      expect(a.skipped).toEqual({ link: 1, empty: 1 });
      expect(a.entries.every((e) => e.mtime === MTIME)).toBe(true);
      const auth = a.entries.find((e) => e.path === 'var/log/auth.log')!;
      expect(auth.data).toEqual(fx('auth.log'));
      expect(a.entries.find((e) => e.path === LONG)!.data).toEqual(fx('auth.log'));
    });
  }

  for (const name of ['collection.zip', 'zip64.zip']) {
    it(`reads ${name}`, async () => {
      const { a } = await open(name);
      expect(a.kind).toBe('zip');
      expect(a.entries.map((e) => e.path)).toEqual([...EXPECTED, 'nested/logs.tar.gz']);
      expect(a.skipped).toEqual({ empty: 1, 'macOS metadata': 1 });
      expect(a.entries[0].mtime).toBe(MTIME);
      expect(a.entries.find((e) => e.path === 'var/log/wtmp')!.data).toEqual(fx('wtmp'));
      expect(a.entries.find((e) => e.path === 'var/log/syslog')!.data).toEqual(fx('syslog'));
      // The nested tar.gz is itself an archive once decompressed.
      const nested = await unwrap(a.entries.at(-1)!.data);
      expect((await readArchive(nested.data))!.entries.map((e) => e.path)).toEqual(EXPECTED);
    });
  }

  it('does not mistake logs for archives', () => {
    for (const n of ['auth.log', 'syslog', 'wtmp', 'lastlog', 'audit.log', 'passwd']) {
      expect(isTar(fx(n)), n).toBe(false);
      expect(isZip(fx(n)), n).toBe(false);
    }
  });

  it('stops at a damaged tar header instead of reading garbage', () => {
    const t = fx('archive/gnu.tar').slice();
    const at = Buffer.from(t).indexOf('var/log/syslog'); // the third file's header
    expect(at % 512).toBe(0);
    t[at + 3] ^= 0xff;
    const a = untar(t);
    expect(a.skipped['damaged header']).toBe(1);
    expect(a.entries.length).toBeLessThan(EXPECTED.length);
  });

  it('decompresses whole .xz and .zst files', async () => {
    for (const [n, kind] of [['codec/syslog.xz', 'xz'], ['codec/syslog.zst', 'zstd']]) {
      const r = await unwrap(fx(n));
      expect(r.chain).toEqual([kind]);
      expect(r.data).toEqual(fx('syslog'));
    }
  });

  it('names and groups files by path', () => {
    expect(baseName('var/log/auth.log.2.gz')).toBe('auth.log');
    expect(baseName('x.tar.gz/var/log/lastlog')).toBe('lastlog');
    const f = (id: number, name: string) => ({ id, name, parser: 'access', size: 1, compressed: null, records: 1, errors: 0, ms: 1 });
    const g = groupRotated([f(1, 'log/nginx/access.log'), f(2, 'log/nginx/access.log.1'), f(3, 'log/apache2/access.log')]);
    expect(g.map((x) => [x.name, x.files.length])).toEqual([['log/nginx/access.log', 2], ['log/apache2/access.log', 1]]);
  });
});

describe('folders', () => {
  // Minimal stand-ins for the browser's FileSystemEntry API.
  const fileEntry = (fullPath: string, body: string) => ({
    isFile: true, isDirectory: false, name: fullPath.split('/').pop()!, fullPath,
    file: (ok: (f: File) => void) => ok(new File([body], fullPath.split('/').pop()!, { lastModified: 1000 })),
  });
  const dirEntry = (fullPath: string, children: unknown[]) => ({
    isFile: false, isDirectory: true, name: fullPath.split('/').pop()!, fullPath,
    // Hand back children in batches of 2, like readEntries' ~100-entry pages.
    createReader: () => { let k = 0; return { readEntries: (ok: (b: unknown[]) => void) => { const b = children.slice(k, k + 2); k += 2; queueMicrotask(() => ok(b)); } }; },
  });

  it('walks dropped folders recursively, keeping paths', async () => {
    const { filesFromEntries } = await import('../src/ui/folders');
    const tree = dirEntry('/log', [
      fileEntry('/log/auth.log', 'a'), fileEntry('/log/auth.log.1', 'b'), fileEntry('/log/.DS_Store', 'x'),
      dirEntry('/log/apt', [fileEntry('/log/apt/history.log', 'c'), fileEntry('/log/apt/eipp.log.xz', '')]),
      fileEntry('/log/syslog', 'd'),
    ]);
    const { files, skipped } = await filesFromEntries([tree as unknown as FileSystemEntry]);
    expect(files.map((f) => f.name)).toEqual(['log/auth.log', 'log/auth.log.1', 'log/apt/history.log', 'log/syslog']);
    expect(files[0].lastModified).toBe(1000);
    expect(skipped).toBe(2);
  });
});
