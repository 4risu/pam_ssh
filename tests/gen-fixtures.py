#!/usr/bin/env python3
# Regenerate tests/fixtures: keys in every format pam_ssh reads, signatures
# for sshkey_verify(), certificates and public key blobs for
# sshkey_from_blob(). Needs ssh-keygen and the Python "cryptography"
# package. The keys are throwaway test keys; their passphrase is
# "test pass 1", except for files ending in _plain, which are unencrypted.
#
# After regenerating, refresh tests/keys.expected:
#   make check; cp tests/keys.out $(srcdir)/tests/keys.expected
# and check with git diff that only the hashes changed.
import base64, os, shutil, struct, subprocess, sys, tempfile
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import dsa, ec, padding, utils

PW = 'test pass 1'
out = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else
                      os.path.join(os.path.dirname(__file__), 'fixtures'))
os.makedirs(out, exist_ok=True)
tmp = tempfile.mkdtemp()


def run(*a):
    subprocess.run(a, check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)


def st(b):
    return struct.pack('>I', len(b)) + b


def mp(n):
    return st(n.to_bytes((n.bit_length() + 8) // 8, 'big') if n else b'')


def save(name, data):
    with open(os.path.join(out, name), 'wb') as f:
        f.write(data)


def openssh_file(blob):
    b = base64.b64encode(blob).decode()
    return ('-----BEGIN OPENSSH PRIVATE KEY-----\n' +
            '\n'.join(b[i:i + 70] for i in range(0, len(b), 70)) +
            '\n-----END OPENSSH PRIVATE KEY-----\n').encode()


def pubblob(pubfile):
    return base64.b64decode(open(pubfile).read().split()[1])


# ssh-keygen keys: OpenSSH format, and PEM and PKCS#8 where they exist
for t, bits in (('rsa', 2048), ('rsa', 3072), ('ecdsa', 256), ('ecdsa', 384),
                ('ecdsa', 521), ('ed25519', 0)):
    fmts = ['openssh'] + ([] if t == 'ed25519' else ['pem', 'pkcs8'])
    for fmt in fmts:
        n = 'k_%s%s_%s' % (t, bits or '', fmt)
        m = {'openssh': 'RFC4716', 'pem': 'PEM', 'pkcs8': 'PKCS8'}[fmt]
        run('ssh-keygen', '-q', '-t', t, *(['-b', str(bits)] if bits else []),
            '-m', m, '-N', PW, '-C', n, '-f', os.path.join(tmp, n))
        shutil.copy(os.path.join(tmp, n), os.path.join(out, n))
        shutil.copy(os.path.join(tmp, n + '.pub'), os.path.join(out, n + '.pub'))
        save('pub_%s.blob' % n[2:], pubblob(os.path.join(tmp, n + '.pub')))

# ML-DSA hybrids, those that ssh-keygen has (ML-DSA-44 + Ed25519: OpenSSH
# 10.6; ML-DSA-87 + P-384: later): an encrypted key, an unencrypted one, and
# broken copies of the latter
def mldsa_edit(src, change):
    """The unencrypted key file src with its type name, public and private
    part replaced by change(name, pk, sk)"""
    lines = open(src).read().split('\n')
    blob = base64.b64decode(''.join(l for l in lines
                                    if l and not l.startswith('-----')))

    def rd(b, o):
        n = struct.unpack('>I', b[o:o + 4])[0]
        return b[o + 4:o + 4 + n], o + 4 + n

    o = len(b'openssh-key-v1\0')
    cipher, o = rd(blob, o)
    kdf, o = rd(blob, o)
    kdfo, o = rd(blob, o)
    nkeys = blob[o:o + 4]
    pub, o = rd(blob, o + 4)
    priv, o = rd(blob, o)
    name, p = rd(priv, 8)
    pk, p = rd(priv, p)
    sk, p = rd(priv, p)
    comment, p = rd(priv, p)
    name, pk, sk = change(name, pk, sk)
    body = priv[:8] + st(name) + st(pk) + st(sk) + st(comment)
    i = 1
    while len(body) % 8:
        body += bytes([i])
        i += 1
    return openssh_file(b'openssh-key-v1\0' + st(cipher) + st(kdf) +
                        st(kdfo) + nkeys + st(pub) + st(body))


broken = {'shortpk': lambda name, pk, sk: (name, pk[:-1], sk),
          'nopk': lambda name, pk, sk: (name, b'', sk),
          'shortsk': lambda name, pk, sk: (name, pk, sk[:-1]),
          'longsk': lambda name, pk, sk: (name, pk, sk + b'\0')}
# the P-384 half is itself a point and a number: also bytes after the point,
# a point off the curve, and no number at all after part of the seed
broken87 = {'longpk': lambda name, pk, sk: (name, pk + b'\0', sk),
            'badpoint': lambda name, pk, sk:
                (name, pk[:-1] + bytes([pk[-1] ^ 1]), sk),
            'shortseed': lambda name, pk, sk: (name, pk, sk[:31])}
q = subprocess.run(['ssh', '-Q', 'key'], capture_output=True).stdout.split()
for t, modes in (('mldsa44-ed25519', broken),
                 ('mldsa87-p384', {**broken, **broken87})):
    if b'ssh-' + t.encode() not in q:
        print('ssh-keygen lacks %s: no fixtures for it' % t, file=sys.stderr)
        continue
    for n, pw in (('k_%s_openssh' % t, PW), ('k_%s_plain' % t, '')):
        run('ssh-keygen', '-q', '-t', t, '-N', pw, '-C', n,
            '-f', os.path.join(tmp, n))
        shutil.copy(os.path.join(tmp, n), os.path.join(out, n))
        shutil.copy(os.path.join(tmp, n + '.pub'),
                    os.path.join(out, n + '.pub'))
    save('pub_%s_openssh.blob' % t,
         pubblob(os.path.join(tmp, 'k_%s_openssh.pub' % t)))
    for mode, change in modes.items():
        save('k_%s_%s_plain' % (t, mode),
             mldsa_edit(os.path.join(tmp, 'k_%s_plain' % t), change))

# DSA, which OpenSSH 10 no longer generates: PEM, PKCS#8 and OpenSSH format
dk = dsa.generate_private_key(1024)
for fmt, pf in (('pem', ser.PrivateFormat.TraditionalOpenSSL),
                ('pkcs8', ser.PrivateFormat.PKCS8)):
    save('k_dsa_' + fmt, dk.private_bytes(
        ser.Encoding.PEM, pf, ser.BestAvailableEncryption(PW.encode())))
pn = dk.private_numbers()
pp = pn.public_numbers.parameter_numbers
pub = (st(b'ssh-dss') + mp(pp.p) + mp(pp.q) + mp(pp.g) +
       mp(pn.public_numbers.y))
priv = b'\1\2\3\4' * 2 + pub + mp(pn.x) + st(b'k_dsa_openssh_plain')
i = 1
while len(priv) % 8:
    priv += bytes([i])
    i += 1
save('k_dsa_openssh_plain', openssh_file(
    b'openssh-key-v1\0' + st(b'none') + st(b'none') + st(b'') +
    struct.pack('>I', 1) + st(pub) + st(priv)))
save('pub_dsa.blob', pub)

# signatures over "data", made by OpenSSL, for sshkey_verify()
data = b'pam_ssh verify test data\n'
save('data', data)


def load(n):
    return ser.load_pem_private_key(open(os.path.join(out, n), 'rb').read(),
                                    PW.encode())


def sigs(n, blob):
    save(n + '.sig', blob)
    bad = bytearray(blob)
    bad[-5] ^= 1
    save(n + '.badsig', bytes(bad))


for n in ('k_rsa2048_pem', 'k_rsa3072_pem'):
    sigs(n, st(b'ssh-rsa') +
         st(load(n).sign(data, padding.PKCS1v15(), hashes.SHA1())))
for bits, h in ((256, hashes.SHA256()), (384, hashes.SHA384()),
                (521, hashes.SHA512())):
    n = 'k_ecdsa%d_pem' % bits
    r, s = utils.decode_dss_signature(load(n).sign(data, ec.ECDSA(h)))
    sigs(n, st(b'ecdsa-sha2-nistp%d' % bits) + st(mp(r) + mp(s)))
r, s = utils.decode_dss_signature(dk.sign(data, hashes.SHA1()))
sigs('k_dsa_pem', st(b'ssh-dss') +
     st(r.to_bytes(20, 'big') + s.to_bytes(20, 'big')))

# certificates: the CA signature is checked when the blob is parsed
for ca, alg in (('k_rsa2048_openssh', 'ssh-rsa'),
                ('k_rsa2048_openssh', 'rsa-sha2-512'),
                ('k_ecdsa256_openssh', None), ('k_ecdsa384_openssh', None),
                ('k_ecdsa521_openssh', None), ('k_ed25519_openssh', None)):
    for subj in ('k_rsa3072_openssh', 'k_ecdsa384_openssh',
                 'k_ed25519_openssh'):
        tag = 'cert_%s%s_on_%s' % (ca[2:].split('_')[0],
                                   '_' + alg if alg else '',
                                   subj[2:].split('_')[0])
        p = os.path.join(tmp, tag)
        shutil.copy(os.path.join(tmp, subj + '.pub'), p + '.pub')
        run('ssh-keygen', '-q', '-s', os.path.join(tmp, ca), '-P', PW,
            *(['-t', alg] if alg else []), '-I', 'id', '-n', 'u', p + '.pub')
        b = pubblob(p + '-cert.pub')
        save(tag + '.blob', b)
        bad = bytearray(b)
        bad[-10] ^= 1
        save(tag + '.badblob', bytes(bad))

# an ML-DSA-87 + P-384 certificate, alone and in a private key file, which
# ssh-keygen does not write: the agent gets such keys in this form
if b'ssh-mldsa87-p384' in q:
    n = 'k_mldsa87-p384_plain'
    run('ssh-keygen', '-q', '-s', os.path.join(tmp, 'k_ed25519_openssh'),
        '-P', PW, '-I', 'id', '-n', 'u', os.path.join(tmp, n + '.pub'))
    b = pubblob(os.path.join(tmp, n + '-cert.pub'))
    save('cert_ed25519_on_mldsa87-p384.blob', b)
    bad = bytearray(b)
    bad[-10] ^= 1
    save('cert_ed25519_on_mldsa87-p384.badblob', bytes(bad))
    save('k_mldsa87-p384_cert_plain', mldsa_edit(
        os.path.join(tmp, n),
        lambda name, pk, sk: (name + b'-cert', b, sk)))

shutil.rmtree(tmp)
for n in os.listdir(out):
    os.chmod(os.path.join(out, n), 0o644)
