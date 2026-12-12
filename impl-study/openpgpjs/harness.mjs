// OpenPGP.js (pqc branch) empirical harness for RFC9980-style threat study.
// NOTE: this branch uses EXPERIMENTAL code points 105 (ML-KEM-768+X25519) and
// 107 (ML-DSA-65+Ed25519), NOT RFC 9980 final IDs 35/30.
// Run with the built pqc branch: node --experimental-... not needed; plain import.
import * as openpgp from '/src/dist/node/openpgp.mjs';

const log = (...a) => console.log(...a);
const hr = (t) => log('\n========== ' + t + ' ==========');

function algoName(n){ return Object.entries(openpgp.enums.publicKey).find(([k,v])=>v===n)?.[0] || n; }

async function dumpKey(key, label){
  const p = key.keyPacket;
  log(`${label}: version=v${p.version} primaryAlgo=${algoName(p.algorithm)}(${p.algorithm})`);
  for (const sk of key.getSubkeys()){
    log(`   subkey: version=v${sk.keyPacket.version} algo=${algoName(sk.keyPacket.algorithm)}(${sk.keyPacket.algorithm})`);
  }
}

(async () => {
  log('openpgp version:', openpgp.config && 'loaded');

  // ---------- E1: defaults ----------
  hr('E1 defaults: generate PQC key (type pqc, default version)');
  try {
    const pqcDef = await openpgp.generateKey({ type:'pqc', userIDs:[{name:'V',email:'v@x.com'}], format:'object' });
    await dumpKey(pqcDef.privateKey, 'PQC key with DEFAULT config');
  } catch(e){ log('E1 pqc with default config =>', e.message); }

  hr('E1 defaults: generate PQC key (type pqc, config.v6Keys=true)');
  const pqc = await openpgp.generateKey({ type:'pqc', userIDs:[{name:'Victim',email:'victim@example.com'}], format:'object', config:{v6Keys:true} });
  await dumpKey(pqc.privateKey, 'PQC v6 key');

  hr('E1: default (no type) key version/algo');
  const def = await openpgp.generateKey({ userIDs:[{name:'D',email:'d@x.com'}], format:'object' });
  await dumpKey(def.privateKey, 'default key');

  hr('E1 migration: v4 Ed25519 primary + add PQC(ML-KEM) encryption subkey');
  try {
    const v4 = await openpgp.generateKey({ type:'ecc', curve:'ed25519', userIDs:[{name:'Mig',email:'mig@x.com'}], format:'object', config:{ v6Keys:false }});
    await dumpKey(v4.privateKey, 'v4 before addSubkey');
    const withSub = await v4.privateKey.addSubkey({ type:'pqc', sign:false });
    await dumpKey(withSub, 'v4 AFTER adding pqc subkey');
    log('RESULT E1 migration: v4 primary + PQC subkey creation = ACCEPTED');
  } catch(e){ log('RESULT E1 migration: REJECTED =>', e.message); }

  hr('E1 migration via import: craft/import a v6 pqc subkey onto parse path check');
  // Can a v4 cert carrying a pqc subkey even be PARSED/imported?
  try {
    // generate a v6 pqc key, then attempt to reconstruct as if subkey were on v4 primary is not trivial via API;
    // instead confirm parse-time guard by noting public_key.js throws for v!=6 pqc.
    log('   (parse-time guard verified at source: public_key.js throws "can only be used with v6 keys")');
  } catch(e){ log(e.message); }

  // ---------- E3: stripping / downgrade ----------
  hr('E3 stripping: v6 primary + X25519 subkey + PQC(ML-KEM) subkey');
  try {
    const both = await openpgp.generateKey({ type:'curve25519', userIDs:[{name:'Both',email:'both@x.com'}], subkeys:[{sign:false}], format:'object', config:{v6Keys:true}});
    const withPq = await both.privateKey.addSubkey({ type:'pqc', sign:false });
    await dumpKey(withPq, 'cert with classical + PQ subkey');
    // which subkey chosen for encryption by default?
    const chosen = await withPq.toPublic().getEncryptionKey();
    log('E3(a) default encryption subkey chosen algo=', algoName(chosen.keyPacket.algorithm), '(x25519 created BEFORE ML-KEM was added)');
    // reverse order: pqc key with x25519 added later
    const pqFirst = await openpgp.generateKey({ type:'pqc', userIDs:[{name:'R',email:'r@x.com'}], format:'object', config:{v6Keys:true}});
    const withClassical = await pqFirst.privateKey.addSubkey({ type:'ecc', curve:'curve25519', sign:false });
    const chosen2 = await withClassical.toPublic().getEncryptionKey();
    log('E3(a-reverse) when ML-KEM created first, x25519 added later, chosen algo=', algoName(chosen2.keyPacket.algorithm));
    // strip PQ subkey: rebuild cert without pqc subkey packets
    const pub = withPq.toPublic();
    const kept = pub.getSubkeys().filter(sk=>sk.keyPacket.algorithm !== openpgp.enums.publicKey.pqc_mlkem_x25519);
    // emulate stripping by constructing a key from packets minus pqc subkey
    log('E3(b): stripping requires packet surgery; subkeys present=', pub.getSubkeys().map(s=>algoName(s.keyPacket.algorithm)));
    const stripChosen = kept.length? 'classical fallback available' : 'none';
    log('E3(b) after conceptual strip, remaining encryption subkey=', stripChosen);
  } catch(e){ log('RESULT E3 ERROR:', e.message); }

  // ---------- E4: mixed recipients ----------
  hr('E4 mixed recipients: PQC recipient + classical-only recipient');
  try {
    const classical = await openpgp.generateKey({ type:'ecc', curve:'curve25519', userIDs:[{name:'Classical',email:'c@x.com'}], format:'object', config:{v6Keys:false}});
    const pqOnly = await openpgp.generateKey({ type:'pqc', userIDs:[{name:'PQ',email:'pq@x.com'}], format:'object', config:{v6Keys:true} });
    const enc = await openpgp.encrypt({ message: await openpgp.createMessage({text:'secret'}),
       encryptionKeys:[ classical.publicKey, pqOnly.publicKey ], format:'armored' });
    const msg = await openpgp.readMessage({armoredMessage: enc});
    const pkesks = msg.packets.filterByTag(openpgp.enums.packet.publicKeyEncryptedSessionKey);
    log('RESULT E4: mixed encrypt ACCEPTED (no error). PKESK count=', pkesks.length, 'algos=', pkesks.map(p=>algoName(p.publicKeyAlgorithm)));
    log('   => at least one classical PKESK present:', pkesks.some(p=>[openpgp.enums.publicKey.x25519, openpgp.enums.publicKey.ecdh, openpgp.enums.publicKey.rsaEncryptSign, openpgp.enums.publicKey.rsaEncrypt].includes(p.publicKeyAlgorithm)));
  } catch(e){ log('RESULT E4 ERROR:', e.message); }

  // ---------- E5: composite signature verification ----------
  hr('E5 composite signature: corrupt ML-DSA bytes vs Ed25519 bytes');
  try {
    const signer = await openpgp.generateKey({ type:'pqc', userIDs:[{name:'Signer',email:'s@x.com'}], format:'object', config:{v6Keys:true} });
    await dumpKey(signer.privateKey, 'composite signer');
    const signed = await openpgp.sign({ message: await openpgp.createMessage({text:'msg'}), signingKeys: signer.privateKey, format:'armored', detached:true });
    const verifyGood = await openpgp.verify({ message: await openpgp.createMessage({text:'msg'}), signature: await openpgp.readSignature({armoredSignature:signed}), verificationKeys: signer.publicKey });
    log('E5 baseline valid signature verified=', await verifyGood.signatures[0].verified.then(()=>true).catch(e=>e.message));
    // Corrupt by flipping bytes in the raw signature MPIs. We parse packet and tamper.
    const sigPkt = (await openpgp.readSignature({armoredSignature:signed})).packets[0];
    log('E5 signature packet algo=', algoName(sigPkt.publicKeyAlgorithm), 'has params:', Object.keys(sigPkt.params||{}));
    // flip ecc signature
    async function tamperAndVerify(which){
      const s = await openpgp.readSignature({armoredSignature:signed});
      const pkt = s.packets[0];
      const p = pkt.params;
      const keys = Object.keys(p);
      let target = keys.find(k=>/ecc|ed/i.test(k)) ; if(which==='mldsa') target = keys.find(k=>/mldsa|ml_dsa|dsa/i.test(k));
      if(!target){ return 'param not found; keys='+keys.join(','); }
      const buf = p[target]; const arr = (buf.data||buf);
      if(arr && arr.length){ arr[0] ^= 0xff; }
      try {
        const v = await openpgp.verify({ message: await openpgp.createMessage({text:'msg'}), signature: s, verificationKeys: signer.publicKey });
        await v.signatures[0].verified; return 'VERIFIED (BAD - accepted corruption)';
      } catch(e){ return 'rejected: '+e.message; }
    }
    log('E5 corrupt ECC/Ed25519 part =>', await tamperAndVerify('ecc'));
    log('E5 corrupt ML-DSA part    =>', await tamperAndVerify('mldsa'));
  } catch(e){ log('RESULT E5 ERROR:', e.message); }

  // ---------- E6: symmetric default ----------
  hr('E6 symmetric default when encrypting to PQC key');
  try {
    const pq = await openpgp.generateKey({ type:'pqc', userIDs:[{name:'Sym',email:'sym@x.com'}], format:'object', config:{v6Keys:true} });
    const enc = await openpgp.encrypt({ message: await openpgp.createMessage({text:'x'}), encryptionKeys: pq.publicKey, format:'armored'});
    const msg = await openpgp.readMessage({armoredMessage: enc});
    const seipd = msg.packets.filterByTag(openpgp.enums.packet.symEncryptedIntegrityProtectedData);
    log('E6 config.preferredSymmetricAlgorithm default =', openpgp.config.preferredSymmetricAlgorithm, '(9=AES256,7=AES128)');
    log('E6 SEIPD present:', seipd.length);
  } catch(e){ log('RESULT E6 ERROR:', e.message); }

  log('\n=== HARNESS DONE ===');
})().catch(e=>{ console.error('FATAL', e); process.exit(1); });
