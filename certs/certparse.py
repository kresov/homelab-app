"""Certificate and CSR parsing with `cryptography` only. Keys are never kept."""
import hashlib
import ipaddress
from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


class CertParseError(Exception):
    """The upload is not a usable certificate / CSR (message is safe to show)."""


@dataclass(frozen=True)
class CertInfo:
    sha256: str
    serial_hex: str
    subject_dn: str
    common_name: str | None
    sans: tuple[str, ...]
    issuer_dn: str
    aki: str | None
    ski: str | None
    not_before: datetime
    not_after: datetime
    key_type: str
    sig_alg: str
    is_ca: bool
    eku: tuple[str, ...]
    pem: str


@dataclass
class CsrInfo:
    common_name: str | None
    sans: tuple[str, ...]
    key_type: str
    signature_valid: bool
    pem: str


_EKU_NAMES = {
    ExtendedKeyUsageOID.SERVER_AUTH: "serverAuth",
    ExtendedKeyUsageOID.CLIENT_AUTH: "clientAuth",
    ExtendedKeyUsageOID.CODE_SIGNING: "codeSigning",
    ExtendedKeyUsageOID.EMAIL_PROTECTION: "emailProtection",
    ExtendedKeyUsageOID.TIME_STAMPING: "timeStamping",
    ExtendedKeyUsageOID.OCSP_SIGNING: "OCSPSigning",
}


def _naive_utc(dt: datetime) -> datetime:
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _key_type(pub) -> str:
    if isinstance(pub, rsa.RSAPublicKey):
        return f"RSA {pub.key_size}"
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"EC {pub.curve.name.replace('secp', 'P-').replace('r1', '').replace('sect', 'K-')}"
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519"
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448"
    return type(pub).__name__


def _sans(ext_list) -> tuple[str, ...]:
    out = set()
    for gn in ext_list:
        if isinstance(gn, x509.DNSName):
            out.add(f"dns:{gn.value.lower()}")
        elif isinstance(gn, x509.IPAddress):
            out.add(f"ip:{gn.value}")
        elif isinstance(gn, x509.RFC822Name):
            out.add(f"email:{gn.value}")
        elif isinstance(gn, x509.UniformResourceIdentifier):
            out.add(f"uri:{gn.value}")
    return tuple(sorted(out))


def _cn(name: x509.Name) -> str | None:
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(attrs[0].value) if attrs else None


def _sig_alg(cert) -> str:
    try:
        h = cert.signature_hash_algorithm
    except Exception:
        h = None
    name = cert.signature_algorithm_oid._name
    return name if name != "Unknown OID" else (h.name if h else cert.signature_algorithm_oid.dotted_string)


def info_from_x509(cert: x509.Certificate) -> CertInfo:
    der = cert.public_bytes(serialization.Encoding.DER)
    try:
        sans = _sans(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    except x509.ExtensionNotFound:
        sans = ()
    try:
        aki = cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier
        aki = aki.hex() if aki else None
    except x509.ExtensionNotFound:
        aki = None
    try:
        ski = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest.hex()
    except x509.ExtensionNotFound:
        ski = None
    try:
        is_ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        is_ca = False
    try:
        eku_ext = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        eku = tuple(_EKU_NAMES.get(o, o.dotted_string) for o in eku_ext)
    except x509.ExtensionNotFound:
        eku = ()
    return CertInfo(
        sha256=hashlib.sha256(der).hexdigest(),
        serial_hex=format(cert.serial_number, "x"),
        subject_dn=cert.subject.rfc4514_string(),
        common_name=_cn(cert.subject),
        sans=sans,
        issuer_dn=cert.issuer.rfc4514_string(),
        aki=aki,
        ski=ski,
        not_before=_naive_utc(cert.not_valid_before_utc),
        not_after=_naive_utc(cert.not_valid_after_utc),
        key_type=_key_type(cert.public_key()),
        sig_alg=_sig_alg(cert),
        is_ca=is_ca,
        eku=eku,
        pem=cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
    )


def parse_certs(data: bytes, password: bytes | None = None) -> list[CertInfo]:
    """PEM (one or many), DER or PKCS#12. Certificates only, keys are discarded."""
    if not data:
        raise CertParseError("The file is empty.")
    try:
        if b"-----BEGIN CERTIFICATE-----" in data or b"-----BEGIN X509 CERTIFICATE-----" in data:
            certs = x509.load_pem_x509_certificates(data)
            if certs:
                return [info_from_x509(c) for c in certs]
        try:
            return [info_from_x509(x509.load_der_x509_certificate(data))]
        except ValueError:
            pass
        try:
            _key, cert, extra = pkcs12.load_key_and_certificates(data, password)
        except ValueError as exc:
            raise CertParseError(
                "Could not read the file as a certificate, or the .p12 password is wrong."
            ) from exc
        found = ([cert] if cert else []) + list(extra or [])
        if not found:
            raise CertParseError("The .p12 file contains no certificates.")
        return [info_from_x509(c) for c in found]
    except CertParseError:
        raise
    except Exception as exc:  # malformed input of any other kind
        raise CertParseError("Could not read the file as a certificate.") from exc


def _csr_signature_valid(csr: x509.CertificateSigningRequest) -> bool:
    try:
        return bool(csr.is_signature_valid)
    except (InvalidSignature, ValueError):
        return False


def parse_csr(data: bytes) -> CsrInfo:
    try:
        if b"-----BEGIN" in data:
            csr = x509.load_pem_x509_csr(data)
        else:
            csr = x509.load_der_x509_csr(data)
    except Exception as exc:
        raise CertParseError("Could not read the file as a certificate signing request.") from exc
    try:
        sans = _sans(csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    except x509.ExtensionNotFound:
        sans = ()
    except ValueError as exc:
        raise CertParseError("The CSR has malformed extensions.") from exc
    return CsrInfo(
        common_name=_cn(csr.subject),
        sans=sans,
        key_type=_key_type(csr.public_key()),
        signature_valid=_csr_signature_valid(csr),
        pem=csr.public_bytes(serialization.Encoding.PEM).decode("ascii"),
    )


def weak(info: CertInfo) -> bool:
    """RSA below 2048 bits, or a SHA-1 / MD5 signature."""
    if info.key_type.startswith("RSA "):
        try:
            if int(info.key_type.split()[1]) < 2048:
                return True
        except ValueError:
            pass
    alg = info.sig_alg.lower()
    return "sha1" in alg or "md5" in alg
