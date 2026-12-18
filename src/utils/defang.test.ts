import test from 'node:test';
import assert from 'node:assert/strict';
import { defangUrl, defangHost } from './defang';

test('defangHost replaces all dots with [.]', () => {
  assert.equal(defangHost('paypa1-secure-verify.com'), 'paypa1-secure-verify[.]com');
  assert.equal(defangHost('sub.domain.example.co.uk'), 'sub[.]domain[.]example[.]co[.]uk');
  assert.equal(defangHost(''), '');
});

test('defangUrl converts https and http schemes and defangs host', () => {
  assert.equal(
    defangUrl('https://paypa1-secure-verify.com/auth/login?ref=wa_alert'),
    'hxxps://paypa1-secure-verify[.]com/auth/login?ref=wa_alert'
  );
  assert.equal(
    defangUrl('http://dhl-parcel-fee.top/track?id=99104&v=1.2'),
    'hxxp://dhl-parcel-fee[.]top/track?id=99104&v=1.2'
  );
});

test('defangUrl handles IPv4 addresses, ports, and authority credentials', () => {
  assert.equal(
    defangUrl('http://192.0.2.1:8080/login'),
    'hxxp://192[.]0[.]2[.]1:8080/login'
  );
  assert.equal(
    defangUrl('https://example.com@192.0.2.1/login'),
    'hxxps://example[.]com@192[.]0[.]2[.]1/login'
  );
});

test('defangUrl handles schemeless and empty strings safely', () => {
  assert.equal(defangUrl('t.ly/v9K2m'), 't[.]ly/v9K2m');
  assert.equal(defangUrl('   '), '');
});
