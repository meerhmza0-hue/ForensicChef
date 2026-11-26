import { describe, expect, it } from 'vitest';
import { groupRotated, rotationOf } from '../src/views/rotation';
import type { FileInfo } from '../src/core/types';

const file = (id: number, name: string, parser = 'syslog'): FileInfo =>
  ({ id, name, parser, size: 10, compressed: null, records: 1, errors: 0, ms: 1 });

describe('rotated log grouping', () => {
  it('finds the live name of rotated files', () => {
    expect(rotationOf('auth.log')).toEqual({ base: 'auth.log', rank: 0 });
    expect(rotationOf('auth.log.1').base).toBe('auth.log');
    expect(rotationOf('auth.log.12.gz').base).toBe('auth.log');
    expect(rotationOf('messages-20240301').base).toBe('messages');
    expect(rotationOf('secure-20240301.gz').base).toBe('secure');
    expect(rotationOf('wtmp.1').base).toBe('wtmp');
    expect(rotationOf('passwd-').base).toBe('passwd');
    expect(rotationOf('system@0005f1c2a3b4c5d6-0000000000001234-0005f1c2a3b4c5d6.journal').base).toBe('system.journal');
    expect(rotationOf('user-1000@8a7b6c5d4e3f2a1b.journal~').base).toBe('user-1000.journal');
    expect(rotationOf('system.journal').rank).toBe(0);
    // Not rotations
    expect(rotationOf('evidence-17.txt').base).toBe('evidence-17.txt');
    expect(rotationOf('.bash_history').base).toBe('.bash_history');
    expect(rotationOf('kern.log').base).toBe('kern.log');
  });

  it('groups under the live file, newest rotation first', () => {
    const groups = groupRotated([
      file(1, 'auth.log.10.gz'), file(2, 'auth.log.2.gz'), file(3, 'auth.log'), file(4, 'auth.log.1'),
      file(5, 'syslog'), file(6, 'messages-20240301'), file(7, 'messages-20240308.gz'),
    ]);
    const byName = Object.fromEntries(groups.map((g) => [g.name, g.files.map((f) => f.name)]));
    expect(byName['auth.log']).toEqual(['auth.log', 'auth.log.1', 'auth.log.2.gz', 'auth.log.10.gz']);
    expect(byName['syslog']).toEqual(['syslog']);
    expect(byName['messages']).toEqual(['messages-20240308.gz', 'messages-20240301']);
  });

  it('keeps same-named files of different formats apart, and a lone rotation keeps its own name', () => {
    const groups = groupRotated([file(1, 'access.log', 'access'), file(2, 'access.log.1', 'plaintext'), file(3, 'dpkg.log.1', 'packages')]);
    expect(groups.map((g) => g.name).sort()).toEqual(['access.log', 'access.log.1', 'dpkg.log.1']);
  });
});
