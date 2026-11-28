import { test } from 'node:test';
import assert from 'node:assert/strict';
import { textDateTz } from '../src/plugins/registry/bookmarks/util';

test('task date text time zone is read from the text only', () => {
  assert.equal(textDateTz(''), undefined);
  assert.equal(textDateTz('2021-03-01T10:00:00Z'), 'utc');
  assert.equal(textDateTz('2021-03-01T10:00:00.1234567Z'), 'utc');
  assert.equal(textDateTz('2021-03-01T10:00:00+05:00'), 'offset');
  assert.equal(textDateTz('2021-03-01T10:00:00-08:00'), 'offset');
  assert.equal(textDateTz('2021-03-01T10:00:00'), 'none');
  assert.equal(textDateTz('2021-03-01'), 'none');
  assert.equal(textDateTz('3/1/2021 10:00 AM'), 'none');
});
