"""
generate_certs.py — Run ONCE before starting the server.
Creates a self-signed TLS certificate (4096-bit RSA).
"""
import os, datetime, ipaddress
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend

BASE     = os.path.dirname(os.path.abspath(__file__))
CERT_DIR = os.path.join(os.path.dirname(BASE), "certs")
os.makedirs(CERT_DIR, exist_ok=True)

def generate():
    print("[*] Generating 4096-bit RSA key...")
    key = rsa.generate_private_key(65537, 4096, default_backend())
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME,           "PK"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME,      "SecureVault"),
        x509.NameAttribute(NameOID.COMMON_NAME,            "localhost"),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.utcnow())
        .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName([
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
        ]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256(), default_backend())
    )
    key_path  = os.path.join(CERT_DIR, "server.key")
    cert_path = os.path.join(CERT_DIR, "server.crt")
    with open(key_path, "wb") as f:
        f.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()
        ))
    os.chmod(key_path, 0o600)
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    print(f"[✓] Certificate : {cert_path}")
    print(f"[✓] Private key : {key_path}")
    print("[!] Done. You can now run server.py")

if __name__ == "__main__":
    generate()
