import { test } from 'node:test';
import assert from 'node:assert/strict';
import { compileFilters, filtersKey, hasFilters, matchValue, noFilters } from '../src/ui/filters';

const rows = [
  { name: 'temp.exe', ext: '.exe', path: '.\\Users\\a\\Temp' },
  { name: 'TEMP.EXE.txt', ext: '.txt', path: '.\\Users\\a' },
  { name: 'mytemp.exe', ext: '.exe', path: '.\\ProgramData' },
  { name: 'notes.docx', ext: '.docx', path: '.\\Users\\a\\Temp' },
];
const run = (f: Parameters<typeof compileFilters>[0]) => {
  const t = compileFilters(f);
  return rows.filter((r) => !t || t((k) => (r as Record<string, string>)[k] ?? '', () => Object.values(r).join('\u0001'))).map((r) => r.name);
};

test('match types ignore case', () => {
  assert.ok(matchValue('TEMP.exe', 'contains', 'temp'));
  assert.ok(matchValue('TEMP.exe', 'is', 'temp.exe'));
  assert.ok(!matchValue('mytemp.exe', 'is', 'temp.exe'));
  assert.ok(matchValue('Temp.exe', 'starts', 'temp'));
  assert.ok(matchValue('Temp.EXE', 'ends', '.exe'));
  assert.ok(matchValue('notes.docx', 'not', 'temp'));
  assert.ok(!matchValue('TEMP.exe', 'not', 'temp'));
});

test('every column filter must match, plus the free text', () => {
  assert.deepEqual(run({ text: '', cols: [{ col: 'name', op: 'contains', value: 'temp.exe' }, { col: 'ext', op: 'is', value: '.EXE' }] }), ['temp.exe', 'mytemp.exe']);
  assert.deepEqual(run({ text: '', cols: [{ col: 'name', op: 'is', value: 'temp.exe' }, { col: 'ext', op: 'is', value: '.exe' }] }), ['temp.exe']);
  assert.deepEqual(run({ text: 'programdata', cols: [{ col: 'ext', op: 'is', value: '.exe' }] }), ['mytemp.exe']);
  assert.deepEqual(run({ text: '', cols: [{ col: 'path', op: 'ends', value: '\\temp' }, { col: 'name', op: 'not', value: '.exe' }] }), ['notes.docx']);
});

test('empty filters show every row and are ignored in the cache key', () => {
  assert.equal(compileFilters(noFilters()), null);
  assert.equal(compileFilters({ text: '  ', cols: [{ col: 'name', op: 'is', value: '' }] }), null);
  assert.ok(!hasFilters({ text: ' ', cols: [{ col: 'name', op: 'is', value: ' ' }] }));
  assert.equal(filtersKey({ text: ' A ', cols: [{ col: 'x', op: 'is', value: '' }] }), filtersKey({ text: 'a', cols: [] }));
});
