const test = require('node:test');
const assert = require('node:assert');

globalThis.window = globalThis; // generator.js expects a browser "window"
require('../extension/generator.js');

const all = { upper: true, lower: true, digits: true, symbols: true };

test('password has the requested length', () => {
  assert.strictEqual(PassGenerator.generate({ ...all, length: 20 }).password.length, 20);
});

test('short lengths are raised to the minimum', () => {
  assert.strictEqual(PassGenerator.generate({ ...all, length: 4 }).password.length, 12);
});

test('password contains every character type', () => {
  const { password } = PassGenerator.generate({ ...all, length: 20 });
  for (const re of [/[A-Z]/, /[a-z]/, /[0-9]/, /[^A-Za-z0-9]/]) assert.match(password, re);
});

test('no character types selected is an error', () => {
  assert.throws(() => PassGenerator.generate({ length: 20 }));
});
