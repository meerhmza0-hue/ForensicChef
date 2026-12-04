import { test } from 'node:test';
import assert from 'node:assert/strict';
import { dateSortKey, USER_FOLDER_RE } from '../src/plugins/amcache/dashboard';

test('dateSortKey orders stored MM/DD/YYYY text without changing it', () => {
  assert.equal(dateSortKey('02/29/2024 00:00:00'), '2024-02-29 00:00:00');
  assert.equal(dateSortKey('07/14/2026'), '2026-07-14 00:00:00');
  // Invalid dates as stored by Windows are left out of the ordering.
  assert.equal(dateSortKey('32/28/2024 00:00:00'), '');
  assert.equal(dateSortKey('25.11.0'), '');
});

test('user folder match is a plain path match', () => {
  assert.ok(USER_FOLDER_RE.test('c:\\users\\bob\\downloads\\tool.exe'));
  assert.ok(USER_FOLDER_RE.test('c:\\windows\\temp\\x.exe'));
  assert.ok(!USER_FOLDER_RE.test('c:\\program files\\app\\app.exe'));
});
