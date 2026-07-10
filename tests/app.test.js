const test = require('node:test');
const assert = require('node:assert/strict');
const { authenticatePasswordLogin } = require('./app.js');

test('default demo credentials login succeeds', () => {
  const result = authenticatePasswordLogin('admin@demo.com', 'Demo123!');
  assert.equal(result.success, true);
  assert.match(result.message, /demo/i);
});

test('wrong password is rejected', () => {
  const result = authenticatePasswordLogin('admin@demo.com', 'wrong-pass');
  assert.equal(result.success, false);
  assert.match(result.message, /salah|tidak valid/i);
});
