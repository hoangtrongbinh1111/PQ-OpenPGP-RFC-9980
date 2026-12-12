// OpenPGP.js (git branch `pqc`, package version 6.0.0; experimental code points 105/107) IRF / forwarding harness.
// Run in node:22 with the built ../../openpgpjs/pqc-src mounted at /src and the exchange dir at /x.
import * as openpgp from '/src/dist/node/openpgp.mjs';
import fs from 'node:fs';
const log = (...a) => console.log(...a);
const cfg = { v6Keys: true };

// hashed-subpacket types of a signature packet, parsed from its serialization (independent of openpgp.js's parser)
function subpkts(sigPacket) {
  const b = sigPacket.write(); const v = b[0]; let p = 4, n;
  if (v === 6) { n = (b[p] << 24) | (b[p + 1] << 16) | (b[p + 2] << 8) | b[p + 3]; p += 4; } else { n = (b[p] << 8) | b[p + 1]; p += 2; }
  const end = p + n, out = [];
  while (p < end) {
    let l = b[p];
    if (l < 192) { p += 1; } else if (l < 255) { l = ((l - 192) << 8) + b[p + 1] + 192; p += 2; } else { l = (b[p + 1] << 24) | (b[p + 2] << 16) | (b[p + 3] << 8) | b[p + 4]; p += 5; }
    const t = b[p] & 0x7f; out.push(t === 35 ? '35=IRF' : String(t)); p += l;
  }
  return `v${v} hashed subpackets [${out.join(',')}]`;
}
// signature packets found in the serialized message (top level; openpgp.js does not compress by default)
function sigsOfBytes(b) {
  const out = []; let i = 0;
  while (i < b.length) {
    const h = b[i]; let tag, hl, ln;
    if (h & 0x40) { tag = h & 0x3f; const l1 = b[i + 1];
      if (l1 < 192) { hl = 2; ln = l1; } else if (l1 < 224) { hl = 3; ln = ((l1 - 192) << 8) + b[i + 2] + 192; }
      else if (l1 === 255) { hl = 6; ln = (b[i + 2] << 24) | (b[i + 3] << 16) | (b[i + 4] << 8) | b[i + 5]; } else { out.push('partial-length packet: not parsed'); break; }
    } else { tag = (h >> 2) & 0xf; const lt = h & 3; hl = 1 + [1, 2, 4][lt]; ln = 0; for (let k = 1; k < hl; k++) ln = (ln << 8) | b[i + k]; }
    if (tag === 8) out.push('compressed packet: not parsed');
    if (tag === 2) out.push(subpkts({ write: () => b.subarray(i + hl, i + hl + ln) }));
    i += hl + ln;
  }
  return out.join('; ') || '(no signature packet found)';
}
async function verifyAsC(fwd, Cpriv, signerPub) {
  try {
    const r = await openpgp.decrypt({ message: fwd, decryptionKeys: Cpriv, verificationKeys: signerPub });
    let v; try { await r.signatures[0].verified; v = 'signature ACCEPTED (verified=true)'; } catch (e) { v = 'signature REJECTED: ' + e.message; }
    return `data=${JSON.stringify(r.data.trim())} ${v}`;
  } catch (e) { return 'decrypt error: ' + e.message; }
}
async function readAll(x) { if (x instanceof Uint8Array) return x; const r = x.getReader(); const parts = []; for (;;) { const { done, value } = await r.read(); if (done) break; parts.push(value); } return Uint8Array.from(parts.flatMap(p => [...p])); }
// forwarder: encrypt RAW inner packet bytes (unchanged) to C, mirroring Message.encrypt but without re-parsing
async function rawWrap(raw, Cpub) {
  const sk = await openpgp.generateSessionKey({ encryptionKeys: Cpub });
  const msg = await openpgp.encryptSessionKey({ ...sk, encryptionKeys: Cpub, format: 'object' });
  const seipd = openpgp.SymEncryptedIntegrityProtectedDataPacket.fromObject({
    version: sk.aeadAlgorithm ? 2 : 1, aeadAlgorithm: sk.aeadAlgorithm ? openpgp.enums.write(openpgp.enums.aead, sk.aeadAlgorithm) : null });
  seipd.packets = { write: () => raw };
  await seipd.encrypt(openpgp.enums.write(openpgp.enums.symmetric, sk.algorithm), sk.data);
  msg.packets.push(seipd);
  return msg;
}
const gen = async (n) => openpgp.generateKey({ type: 'pqc', userIDs: [{ email: `${n}@example.org` }], format: 'object', config: cfg });

(async () => {
  log('openpgp.js pqc branch; keys: v6 pqc (ML-DSA-65+Ed25519 code point 107, ML-KEM-768+X25519 code point 105)');
  const [A, B, C] = await Promise.all(['jsA', 'jsB', 'jsC'].map(gen));
  log(`A=${A.privateKey.getFingerprint().slice(0, 16)}... B=${B.privateKey.getFingerprint().slice(0, 16)}... C=${C.privateKey.getFingerprint().slice(0, 16)}...`);

  log('\n== J-I1 (a) openpgp.encrypt({encryptionKeys: B, signingKeys: A}) default config; B decrypts and verifies');
  const enc = await openpgp.encrypt({ message: await openpgp.createMessage({ text: 'hello from A\n' }), encryptionKeys: B.publicKey, signingKeys: A.privateKey, format: 'binary' });
  const rB = await openpgp.decrypt({ message: await openpgp.readMessage({ binaryMessage: enc }), decryptionKeys: B.privateKey, verificationKeys: A.publicKey });
  await rB.signatures[0].verified;
  const sigA = (await rB.signatures[0].signature).packets[0];
  log('   B: verified=true; A\'s signature:', subpkts(sigA));

  log('\n== J-I2 control: A -> C directly');
  const encC = await openpgp.encrypt({ message: await openpgp.createMessage({ text: 'hello from A\n' }), encryptionKeys: C.publicKey, signingKeys: A.privateKey });
  log('   C:', await verifyAsC(await openpgp.readMessage({ armoredMessage: encC }), C.privateKey, A.publicKey));

  log('\n== J-I3 forwarding: B rebuilds the signed message [A\'s unchanged signature packet, literal data] and encrypts it to C');
  const pl = new openpgp.PacketList(); pl.push(sigA); pl.push((await openpgp.createMessage({ text: rB.data })).packets[0]);
  const innerB = await readAll(pl.write());
  log('   forwarded inner:', sigsOfBytes(innerB));
  log('   C:', await verifyAsC(await rawWrap(innerB, C.publicKey), C.privateKey, A.publicKey));

  log('\n== J-I4 (c) sign-only message (openpgp.sign) encrypted unchanged to C by the forwarder');
  const so = await openpgp.sign({ message: await openpgp.createMessage({ text: 'hello from A\n' }), signingKeys: A.privateKey, format: 'binary' });
  log('   signature:', sigsOfBytes(so));
  log('   C:', await verifyAsC(await rawWrap(so, C.publicKey), C.privateKey, A.publicKey));

  log('\n== J-I5 foreign inner messages (classical signers sqA-ed: v6 Ed25519; goA-ed: v4 EdDSA) forwarded to C by openpgp.js');
  for (const f of ['irf_sqA-ed.inner', 'noirf_sqA-ed.inner', 'irf_goA-ed.inner']) {
    try {
      const signer = f.split('_')[1].replace('.inner', '');
      const kb = fs.readFileSync(`/x/${signer}.pub`);
      const sk = kb.slice(0, 10).toString().startsWith('-----') ? await openpgp.readKey({ armoredKey: kb.toString() }) : await openpgp.readKey({ binaryKey: new Uint8Array(kb) });
      const raw = new Uint8Array(fs.readFileSync('/x/' + f));
      log(`   ${f}: signature ${sigsOfBytes(raw)}`);
      log('      C:', await verifyAsC(await rawWrap(raw, C.publicKey), C.privateKey, sk));
    } catch (e) { log(`   ${f}: error ${e.message}`); }
  }
})().catch(e => { log('FATAL', e); process.exit(1); });
