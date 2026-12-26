import test from 'node:test';
import assert from 'node:assert/strict';
import { escapeCsvCell } from '../src/escape.mjs';
import { exportCsv } from '../src/export-csv.mjs';

test('preserves normal strings and escapes RFC 4180 quotes and commas', () => {
  assert.equal(escapeCsvCell('alice'), 'alice');
  assert.equal(escapeCsvCell('a,b'), '"a,b"');
  assert.equal(escapeCsvCell('say "hi"'), '"say ""hi"""');
});

test('neutralizes leading spreadsheet formula prefixes', () => {
  assert.equal(escapeCsvCell('=SUM(A1:A2)'), "'=SUM(A1:A2)");
  assert.equal(escapeCsvCell('+1+1'), "'+1+1");
  assert.equal(escapeCsvCell('-2+3'), "'-2+3");
  assert.equal(escapeCsvCell('@IMPORTXML("http://evil.invalid")'), "\"'@IMPORTXML(\"\"http://evil.invalid\"\")\"");
  assert.equal(escapeCsvCell('\t=CMD()'), "'\t=CMD()");
  assert.equal(escapeCsvCell('  =1+1'), "'  =1+1");
});

test('exports sanitized CSV rows', () => {
  const csv = exportCsv(['user', 'note'], [{ user: 'bob', note: '=HYPERLINK("http://x","click")' }]);
  assert.equal(csv, 'user,note\nbob,"\'=HYPERLINK(""http://x"",""click"")"\n');
});
