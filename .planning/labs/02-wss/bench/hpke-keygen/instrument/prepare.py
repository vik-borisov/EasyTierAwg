#!/usr/bin/env python3
"""One-call timing wrapper around the original X25519 RAND_bytes expression."""
import difflib,os,shutil,subprocess,tempfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
REPO=HERE.parents[5]
SOURCE=REPO/'target/dpi-phase2-build/tls-constructor03/cargo-home/registry/src/-c6d0cf3731959a74/aws-lc-sys-0.45.0'
name='aws-lc/crypto/fipsmodule/curve25519/curve25519.c'
old=(SOURCE/name).read_text()
needle='void X25519_keypair(uint8_t out_public_value[X25519_PUBLIC_VALUE_LEN],'
wrapper='''// Laboratory metadata hooks; never receive random bytes or key pointers.
extern int easytier_lab_rand_enabled(void);
extern void easytier_lab_rand_begin(size_t len);
extern void easytier_lab_rand_end(int result);
static int easytier_lab_original_rand_bytes(uint8_t *dest, size_t len) {
  const int observed = easytier_lab_rand_enabled();
  if (observed) { easytier_lab_rand_begin(len); }
  const int result = RAND_bytes(dest, len);
  if (observed) { easytier_lab_rand_end(result); }
  return result;
}

'''
if old.count(needle)!=1:raise ValueError('X25519 boundary differs')
new=old.replace(needle,wrapper+needle,1)
call='AWSLC_ABORT_IF_NOT_ONE(RAND_bytes(out_private_key, X25519_PRIVATE_KEY_LEN));'
if new.count(call)!=1:raise ValueError('original one-call check differs')
new=new.replace(call,'AWSLC_ABORT_IF_NOT_ONE(easytier_lab_original_rand_bytes(out_private_key, X25519_PRIVATE_KEY_LEN));',1)
(HERE/'rng.patch').write_text(''.join(difflib.unified_diff(old.splitlines(True),new.splitlines(True),fromfile='a/'+name,tofile='b/'+name)))
with tempfile.TemporaryDirectory(prefix='hpke-keygen-format-',dir=REPO/'target/dpi-phase2-build') as temp:
    temp=Path(temp)
    shutil.copyfile(HERE/'main.rs',temp/'main.rs')
    shutil.copyfile(HERE/'native-clock.rs',temp/'native-clock.rs')
    result=subprocess.run(['rustfmt','--edition','2021','--config','skip_children=true',str(temp/'main.rs')],
                   env={**os.environ,'RUSTUP_TOOLCHAIN':'1.95.0'})
    if result.returncode==0:(HERE/'main.rs').write_bytes((temp/'main.rs').read_bytes())
    else:print('Optional pinned rustfmt unavailable; source retained without installing components.')
