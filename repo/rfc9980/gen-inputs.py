# Generates IPSG input files: inputs/input-<name>.cafe (v3)
import os
here = os.path.dirname(os.path.abspath(__file__))
H = 'S:Sys,A:Prin,B:Prin,M:RawMsg,K:SessionKey,ML:MLK-SecretK,E:ECDHK-SecretK,N:Nat'
SIG = {
 'inv1': 'S:Sys,K:SessionKey',
 'inv9': 'S:Sys,KD:KeyData,KD2:KeyData,D:DataL,D2:DataL',
 'inv10': 'D:Data,DL:DataL,DL2:DataL',
 'cK':   'S:Sys,KD:KeyData,DL:DataL,K:SessionKey',
 'cML':  'S:Sys,KD:KeyData,DL:DataL,ML:MLK-SecretK',
 'cE':   'S:Sys,KD:KeyData,DL:DataL,E:ECDHK-SecretK',
 'cSS':  'S:Sys,KD:KeyData,DL:DataL,SS:MLK-ShareS',
 'cSSE': 'S:Sys,KD:KeyData,DL:DataL,SSE:ECDHK-ShareS',
 'cKEK': 'S:Sys,KD:KeyData,DL:DataL,KE:KeyEncKey',
 'cLT':  'S:Sys,KD:KeyData,DL:DataL,LT:MLK-PriKeyTime',
 'cMD':  'S:Sys,KD:KeyData,DL:DataL,SK:MLDSA-PrivateK',
 'cED':  'S:Sys,KD:KeyData,DL:DataL,ESK:EdDSA-PrivateK',
 'lt':   'S:Sys,LT:MLK-PriKeyTime',
 'lp':   'S:Sys,B:Prin', 'lpE': 'S:Sys,B:Prin',
 'mkM':  'S:Sys,A:Prin', 'mkE': 'S:Sys,A:Prin',
 'us': H, 'eml': H, 'ee': H,
 'sss':  'S:Sys,B:Prin,ML:MLK-SecretK',
 'sssE': 'S:Sys,B:Prin,E:ECDHK-SecretK',
 'kek':  'S:Sys,B:Prin,ML:MLK-SecretK,E:ECDHK-SecretK',
 'kekE': 'S:Sys,B:Prin,ML:MLK-SecretK,E:ECDHK-SecretK',
 'sssH': H, 'kekH': H, 'sssEH': H, 'kekEH': H,
 'loc':  H + ',KD:KeyData,DL:DataL',
 'keySe2': H, 'locS': H + ',KD:KeyData,DL:DataL', 'locSE': H + ',KD:KeyData,DL:DataL', 'keySeE': H,
 'authK': 'S:Sys,A:Prin,B:Prin,M:RawMsg',
 'authC': 'S:Sys,A:Prin,B:Prin,M:RawMsg,KD:KeyData,DL:DataL',
 'auth2': 'S:Sys,A2:Prin,A:Prin,B:Prin,M:RawMsg,K:SessionKey,EC:ECDHK-Cipher,MC:MLK-Cipher,KC:Data,D1:Data,N:Nat',
 'authKE': 'S:Sys,A:Prin,B:Prin,M:RawMsg',
 'authCE': 'S:Sys,A:Prin,B:Prin,M:RawMsg,KD:KeyData,DL:DataL',
 'bind4': 'S:Sys,B:Prin,PKM:MLK-PublicK,PKE:ECDHK-PublicK',
 'bind6': 'S:Sys,B:Prin,PKM:MLK-PublicK,PKE:ECDHK-PublicK',
 'hybSe': H,
 'authHyb': 'S:Sys,A2:Prin,A:Prin,B:Prin,M:RawMsg,K:SessionKey,EC:ECDHK-Cipher,MC:MLK-Cipher,KC:Data,N:Nat',
 'bindKE': 'S:Sys,B:Prin,PKM:MLK-PublicK,PKE:ECDHK-PublicK',
 'bindKM': 'S:Sys,B:Prin,PKM:MLK-PublicK,PKE:ECDHK-PublicK',
 'bindCE': 'S:Sys,B:Prin,PKM:MLK-PublicK,PKE:ECDHK-PublicK,KD:KeyData,DL:DataL',
 'bindCM': 'S:Sys,B:Prin,PKM:MLK-PublicK,PKE:ECDHK-PublicK,KD:KeyData,DL:DataL',
 'authSingle': 'S:Sys,A2:Prin,A:Prin,B:Prin,M:RawMsg,K:SessionKey,EC:ECDHK-Cipher,MC:MLK-Cipher,KC:Data,D2:Data,N:Nat',
 'G6': 'S:Sys,A:Prin,B:Prin,PKM:MLK-PublicK,PKE:ECDHK-PublicK',
 'G4': 'S:Sys,A:Prin,B:Prin,PKM:MLK-PublicK,PKE:ECDHK-PublicK',
 'G4q': 'S:Sys,A:Prin,B:Prin,PKM:MLK-PublicK,PKE:ECDHK-PublicK',
 'bind6': 'S:Sys,B:Prin,PKM:MLK-PublicK,PKE:ECDHK-PublicK',
 'authE': 'S:Sys,A2:Prin,A:Prin,B:Prin,M:RawMsg,K:SessionKey,EC:ECDHK-Cipher,MC:MLK-Cipher,KC:Data,D2:Data,N:Nat',
}
# hybSe, authHyb and bind6 are corollaries, proved directly at an arbitrary
# state from the invariants they combine (proofs/hybSe.cafe, authHyb.cafe, bind6.cafe).
LEMMAS = {
 'inv9': ['inv9', 'inv10'],
 'inv1': ['cK'],
 'cK':   ['inv1', 'inv9', 'inv10'],
 **{c: ['inv9', 'inv10'] for c in ['cML', 'cE', 'cSS', 'cSSE', 'cKEK', 'cLT', 'cMD', 'cED']},
 'lt':   ['cLT'],
 'lp':   ['cML'], 'lpE': ['cE'],
 'mkM':  ['cMD'], 'mkE': ['cED'],
 'us':   [],
 'eml':  ['cML', 'us'], 'ee': ['cE', 'us'],
 'sss':  ['lp', 'lt', 'cSS'],
 'kek':  ['sss', 'cKEK', 'inv10'],
 'sssH': ['sss', 'eml', 'lp', 'lt', 'cSS'],
 'kekH': ['sssH', 'kek', 'cKEK', 'inv10'],
 'sssE': ['lpE', 'cSSE'],
 'kekE': ['sssE', 'cKEK', 'inv10'],
 'sssEH': ['sssE', 'ee', 'lpE', 'cSSE'],
 'kekEH': ['sssEH', 'kekE', 'cKEK', 'inv10'],
 'loc':  ['cK', 'us', 'inv1', 'inv9', 'inv10'],
 'keySe2': ['locS', 'inv1', 'us'],
 'keySeE': ['locSE', 'inv1', 'us'],
 'authK': ['mkM', 'authC'],
 'authC': ['authK', 'inv9', 'inv10'],
 'auth2': ['authC'],
 'authKE': ['mkE', 'authCE'],
 'authCE': ['authKE', 'inv9', 'inv10'],
 'authE': ['authCE'],
 'bind4': ['bind4'],
 'bindKE': ['mkE', 'bindCE'],
 'bindCE': ['bindKE', 'inv9', 'inv10'],
 'bindKM': ['mkM', 'bindCM'],
 'bindCM': ['bindKM', 'inv9', 'inv10'],
 'authSingle': ['authCE'],
 'G6': ['bind6'],
 'G4': ['bindKE'],
 'G4q': ['bindKE'],
}
os.makedirs(os.path.join(here, 'inputs'), exist_ok=True)
for name, lms in LEMMAS.items():
    body = 'ipsgopen INV .\n'
    for l in lms:
        body += f'  inv {l}({SIG[l]}) .\n'
    body += f'  generate {name}({SIG[name]})\n  induction on S:Sys .\nclose\n'
    body += f'set-output {here}/proofs/{name}.cafe .\n:save-proof .\n'
    open(os.path.join(here, 'inputs', f'input-{name}.cafe'), 'w').write(body)
print(' '.join(LEMMAS))
