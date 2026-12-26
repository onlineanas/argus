"""A self-signed certificate made on this computer. The key never leaves it."""

from __future__ import annotations

import datetime as dt
import ipaddress
import os
import socket
from pathlib import Path

DAYS = 397  # browsers distrust certificates that last longer
RENEW = dt.timedelta(days=21)


def addresses(host: str = "") -> list[str]:
    """Names and addresses a browser may use for this computer."""
    found = ["localhost", socket.gethostname(), "127.0.0.1", "::1"]
    # Connecting a UDP socket sends nothing; it only asks which local address would be used.
    for family, probe in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.connect((probe, 9))
                found.append(sock.getsockname()[0])
        except OSError:
            pass
    if host and host not in ("0.0.0.0", "::"):
        found.append(host)
    return list(dict.fromkeys(n for n in found if n))


def _load(path: Path):
    from cryptography import x509

    return x509.load_pem_x509_certificate(path.read_bytes())


def fingerprint(path: Path) -> str:
    from cryptography.hazmat.primitives import hashes

    return _load(path).fingerprint(hashes.SHA256()).hex(":").upper()


def ensure(folder: Path, names: list[str], renew: bool = False) -> tuple[Path, Path]:
    """The certificate and key, made now if there are none, they run out soon, or a name is missing."""
    cert, key = folder / "argus-web.crt", folder / "argus-web.key"
    if not renew and cert.exists() and key.exists():
        try:
            current = _load(cert)
            left = current.not_valid_after_utc - dt.datetime.now(dt.timezone.utc)
            if left > RENEW and set(names) <= _names(current):
                return cert, key
        except ValueError:
            pass  # damaged: make a new one
    _create(cert, key, names)
    return cert, key


def _names(cert) -> set[str]:
    from cryptography import x509

    try:
        extension = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return set()
    return {*extension.get_values_for_type(x509.DNSName), *map(str, extension.get_values_for_type(x509.IPAddress))}


def _create(cert: Path, key: Path, names: list[str]) -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    def entry(name: str):
        try:
            return x509.IPAddress(ipaddress.ip_address(name))
        except ValueError:
            return x509.DNSName(name.encode("idna").decode())

    private = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Argus web (self-signed)")])
    start = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=1)
    made = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(private.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(start + dt.timedelta(days=DAYS))
        .add_extension(x509.SubjectAlternativeName([entry(n) for n in names]), critical=False)
        # Not a certificate authority: someone who trusts it trusts this server and nothing else.
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(private, hashes.SHA256()))
    for path, data in ((key, private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                    serialization.NoEncryption())),
                       (cert, made.public_bytes(serialization.Encoding.PEM))):
        tmp = path.with_name(path.name + ".tmp")
        tmp.unlink(missing_ok=True)
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
