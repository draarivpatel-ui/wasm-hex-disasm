import test from 'node:test';
import assert from 'node:assert/strict';
import { inspectionMarkup } from '../src/app.mjs';
import { parseModule } from '../src/wasm.mjs';
import { moduleBytes, customSection } from './helpers/fixture.mjs';

const payload = "<img src=&\"'>";

test('hex view cannot turn metacharacter bytes into elements', () => {
  const bytes = moduleBytes(customSection('x', [0, 0, 0, 0].concat(Array.from(new TextEncoder().encode(payload)))));
  const mod = parseModule(bytes);
  const hex = inspectionMarkup(mod).hex;
  const tags = Array.from(hex.matchAll(/<\s*\/?\s*([a-z][\w-]*)\b[^>]*>/gi), (match) => match[1].toLowerCase());
  assert.ok(tags.length > 0);
  assert.deepEqual([...new Set(tags)].sort(), ['div', 'span']);
  assert.ok(!tags.includes('img'));
  assert.ok(!tags.includes('script'));
  assert.ok(hex.includes('&lt;img src=&amp;&quot;&#39;&gt;'));
  assert.ok(!hex.includes(payload));
});
