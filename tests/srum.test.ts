import { test } from 'node:test';
import assert from 'node:assert/strict';

import { decompress, xpress } from '../src/core/ese/compress';
import { decodeValue, EseDb, type EseColumn } from '../src/core/ese/ese';
import { oleToString, sidToString, wellKnownSid, formatValue, splitExeInfo, type SrumColumn } from '../src/plugins/srum/model';
import { filetimeToString } from '../src/core/time';

const bytes = (hexs: string) => new Uint8Array(hexs.trim().split(/\s+/).map((x) => parseInt(x, 16)));

test('Xpress (plain LZ77) matches the MS-XCA examples', () => {
  const lit = bytes('3f 00 00 00 61 62 63 64 65 66 67 68 69 6a 6b 6c 6d 6e 6f 70 71 72 73 74 75 76 77 78 79 7a');
  assert.equal(Buffer.from(xpress(lit)).toString('latin1'), 'abcdefghijklmnopqrstuvwxyz');
  const rep = bytes('ff ff ff 1f 61 62 63 17 00 0f ff 26 01');
  assert.equal(Buffer.from(xpress(rep)).toString('latin1'), 'abc'.repeat(100));
});

test('7-bit packed ASCII and UTF-16 values decompress', () => {
  // "Hello" packed 7 bits per character, least significant bit first.
  const chars = [...'Hello'].map((c) => c.charCodeAt(0));
  let acc = 0n;
  chars.forEach((c, i) => { acc |= BigInt(c) << BigInt(7 * i); });
  const packed: number[] = [];
  for (let i = 0; i < Math.ceil((chars.length * 7) / 8); i++) packed.push(Number((acc >> BigInt(8 * i)) & 0xffn));
  const ascii = decompress(new Uint8Array([1 << 3, ...packed]));
  assert.equal(Buffer.from(ascii).toString('latin1').slice(0, 5), 'Hello');
  const wide = decompress(new Uint8Array([2 << 3, ...packed]));
  assert.equal(Buffer.from(wide).toString('utf16le').slice(0, 5), 'Hello');
});

test('uncompressed values pass through unchanged and input is not modified', () => {
  const b = new Uint8Array([0x00, 1, 2, 3]);
  const copy = b.slice();
  assert.equal(decompress(b), b);
  assert.deepEqual(b, copy);
});

test('OLE dates are shown as stored, with no zone shift', () => {
  assert.equal(oleToString(46353.61666666667), '2026-11-27 14:48:00');
  assert.equal(oleToString(46293.62222222222), '2026-09-28 14:56:00');
  assert.equal(oleToString(0), '');
  assert.equal(oleToString(NaN), '');
});

test('FILETIME columns format from the stored value', () => {
  assert.equal(filetimeToString(134396604000261232n), '2026-11-20 15:00:00.0261232');
  const col = { key: 'x', label: 'x', format: 'filetime', ese: { type: 15 } } as unknown as SrumColumn;
  assert.equal(formatValue(col, 0n), '');
});

test('SIDs decode and well-known SIDs are named', () => {
  assert.equal(sidToString(bytes('01 01 00 00 00 00 00 05 12 00 00 00')), 'S-1-5-18');
  assert.equal(sidToString(bytes('01 05 00 00 00 00 00 05 15 00 00 00 c7 35 3a 42 8e 6b 74 84 55 a1 ae c6 e9 03 00 00')), 'S-1-5-21-1111111111-2222222222-3333333333-1001');
  assert.equal(wellKnownSid('S-1-5-18'), 'SYSTEM');
  assert.equal(wellKnownSid('S-1-5-90-0-13'), 'Window Manager (DWM-13)');
  assert.equal(wellKnownSid('S-1-5-21-1-2-3-1001'), '');
});

test('interface LUID shows its interface type', () => {
  const col = { key: 'l', label: 'l', format: 'luid', ese: { type: 15 } } as unknown as SrumColumn;
  assert.equal(formatValue(col, 19985273102270464n), '19985273102270464 (Wi-Fi)');
  assert.equal(formatValue(col, 1689399716741120n), '1689399716741120 (Ethernet)');
  assert.equal(formatValue(col, 14918723555033088n), '14918723555033088 (Proprietary virtual)');
  assert.equal(formatValue(col, 0n), '0');
});

test('column values decode by JET type', () => {
  const c = (type: number, codepage = 0): EseColumn => ({ id: 1, name: 'c', type, typeName: '', size: 0, codepage, kind: 'fixed' });
  assert.equal(decodeValue(c(4), bytes('fe ff ff ff')), -2);
  assert.equal(decodeValue(c(14), bytes('fe ff ff ff')), 4294967294);
  assert.equal(decodeValue(c(15), bytes('01 00 00 00 00 00 00 80')), -9223372036854775807n);
  assert.equal(decodeValue(c(10, 1200), bytes('41 00 42 00')), 'AB');
  assert.equal(decodeValue(c(1), bytes('ff')), true);
});

test('non-ESE input is refused', () => {
  assert.throws(() => new EseDb(new Uint8Array(8192)), /Not an ESE database/);
});

test('"!!name!date!hash!rest" ids split like SrumECmd', () => {
  assert.deepEqual(splitExeInfo('!!wslservice.exe!2026/10/29:22:21:50!742f25!'), { name: 'wslservice.exe', timestamp: '2026-10-29 22:21:50', description: '' });
  assert.deepEqual(splitExeInfo('!!svchost.exe!2045/05/31:04:32:22!1b148![LocalService] [DispBrokerDesktopSvc]'), { name: 'svchost.exe', timestamp: '2045-05-31 04:32:22', description: '[LocalService] [DispBrokerDesktopSvc]' });
  assert.equal(splitExeInfo('\\device\\harddiskvolume3\\windows\\explorer.exe'), undefined);
  assert.equal(splitExeInfo('U'), undefined);
});
