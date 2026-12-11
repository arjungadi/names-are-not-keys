// sigstore-js (@sigstore/verify), offline against a pinned trusted root.
// usage: node js_verify.js TRUSTED_ROOT BUNDLE SAN ISSUER [OWNER_ID [raw|der]]
const fs = require('fs');
const { Verifier, toTrustMaterial, toSignedEntity } = require('@sigstore/verify');
const { bundleFromJSON } = require('@sigstore/bundle');
const { TrustedRoot } = require('@sigstore/protobuf-specs');
const [tr, bundlePath, san, issuer, ownerId, enc] = process.argv.slice(2);
const trust = toTrustMaterial(TrustedRoot.fromJSON(JSON.parse(fs.readFileSync(tr, 'utf8'))));
const bundle = bundleFromJSON(JSON.parse(fs.readFileSync(bundlePath, 'utf8').split('\n')[0]));
const policy = { subjectAlternativeName: san, extensions: { issuer } };
if (ownerId) {
  const b = Buffer.from(ownerId, 'utf8');
  const value = enc === 'der' ? Buffer.concat([Buffer.from([0x0c, b.length]), b]) : b;
  policy.oids = [{ oid: { id: '1.3.6.1.4.1.57264.1.17'.split('.').map(Number) }, value }];
}
try {
  new Verifier(trust, {}).verify(toSignedEntity(bundle), policy);
  console.log('ACCEPT'); process.exit(0);
} catch (e) { console.log(`REJECT ${e.name}: ${e.message}`); process.exit(1); }
