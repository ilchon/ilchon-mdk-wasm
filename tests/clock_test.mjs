import assert from 'node:assert/strict';
import { withClock } from '../tool/clock.mjs';

const original = Date.now;
assert.equal(withClock(1764000000123, () => Date.now()), 1764000000123);
assert.equal(Date.now, original);
assert.throws(() => withClock(12, () => { throw new Error('expected'); }));
assert.equal(Date.now, original);
assert.equal(withClock(13, () => withClock(14, () => Date.now())), 14);
assert.equal(Date.now, original);
console.log('clock restore normal/error/nested: PASS');
