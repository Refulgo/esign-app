"""Throwaway PKI for the writer corpus: root CA, two signers, a TSA, an empty CRL."""
import datetime, pathlib
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

D = pathlib.Path(__file__).resolve().parent.parent / "work" / "pki"
D.mkdir(parents=True, exist_ok=True)
NOW = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
END = NOW + datetime.timedelta(days=3650)

def name(cn): return x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "XX"), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Corpus Test (not a real CA)"), x509.NameAttribute(NameOID.COMMON_NAME, cn)])
def key(): return rsa.generate_private_key(public_exponent=65537, key_size=2048)
def save(stem, k, c):
    (D / f"{stem}.key.pem").write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (D / f"{stem}.cert.pem").write_bytes(c.public_bytes(serialization.Encoding.PEM))

rk = key()
root = (x509.CertificateBuilder().subject_name(name("Corpus Test Root")).issuer_name(name("Corpus Test Root")).public_key(rk.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(NOW).not_valid_after(END)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(rk.public_key()), critical=False)
        .sign(rk, hashes.SHA256()))
save("root", rk, root)
CDP = x509.CRLDistributionPoints([x509.DistributionPoint([x509.UniformResourceIdentifier("http://crl.corpus.invalid/root.crl")], None, None, None)])
def leaf(stem, cn, tsa=False):
    k = key()
    b = (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(root.subject).public_key(k.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(NOW).not_valid_after(END)
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.KeyUsage(True, True, False, False, False, False, False, False, False), critical=True)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(rk.public_key()), critical=False)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False)
         .add_extension(CDP, critical=False))
    if tsa:
        b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
    save(stem, k, b.sign(rk, hashes.SHA256()))
leaf("signer1", "Corpus Signer One")
leaf("signer2", "Corpus Signer Two")
leaf("tsa", "Corpus Test TSA", tsa=True)
crl = (x509.CertificateRevocationListBuilder().issuer_name(root.subject).last_update(NOW).next_update(END)
       .add_extension(x509.CRLNumber(1), critical=False)
       .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(rk.public_key()), critical=False).sign(rk, hashes.SHA256()))
(D / "root.crl").write_bytes(crl.public_bytes(serialization.Encoding.DER))
print("pki ok")
