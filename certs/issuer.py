"""step-ca issuing client: JWK one-time tokens, sign, revoke; key/CSR/p12 helpers.

Nothing here logs or puts into an exception message the provisioner password,
the decrypted provisioner key, generated private keys or p12 passwords.
"""
import hashlib
import ipaddress
import json
import secrets
import time
from datetime import timezone

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.hazmat.primitives.serialization.pkcs12 import PBES
from cryptography.x509.oid import NameOID
from jwcrypto import jwa, jwe, jwk, jwt

# jwcrypto caps PBES2 `p2c` at 16384 by default, but step-ca / step-cli encrypt
# provisioner keys with 100000 (600000 in newer versions). Without raising the
# cap, decrypting a real encryptedKey fails. The key is cached per process (_KEY_CACHE).
jwa.default_max_pbkdf2_iterations = 1_000_000

# Decrypted provisioner keys, per process. A StepCA object is built per request, and the PBES2 KDF
# (hundreds of thousands of rounds) must not run on every issue or revoke. Keyed by URL, provisioner
# and a hash of the password, so a changed password is never served a stale key. Never logged.
_KEY_CACHE = {}

TOKEN_LIFETIME = 300
TIMEOUT = 10


class StepCAError(Exception):
    pass


class StepCANotConfigured(StepCAError):
    pass


def _json(resp):
    """The response body as a dict, or StepCAError (a proxy error page, an empty body...)."""
    try:
        data = resp.json()
    except ValueError:
        data = None
    if not isinstance(data, dict):
        raise StepCAError("step-ca returned an unexpected response")
    return data


def _msg(resp):
    try:
        text = resp.json().get("message") or resp.text
    except Exception:
        text = resp.text
    return str(text)[:300]


class StepCA:
    def __init__(self, url, provisioner, password, root=True):
        self.url = (url or "").rstrip("/")
        self.provisioner = provisioner
        self._password = password
        self.session = requests.Session()
        self.verify = root

    def _cache_key(self):
        return (self.url, self.provisioner, hashlib.sha256(str(self._password).encode()).hexdigest())

    @classmethod
    def from_config(cls, app):
        cfg = app.config
        url = cfg.get("STEPCA_URL")
        password = cfg.get("STEPCA_PROVISIONER_PASSWORD")
        provisioner = cfg.get("STEPCA_PROVISIONER")
        if not url or not password or not provisioner:
            raise StepCANotConfigured("step-ca is not configured (URL or provisioner password missing)")
        return cls(url, provisioner, password, cfg.get("STEPCA_ROOT") or True)

    # -- provisioner key ----------------------------------------------------
    def provisioner_key(self):
        cached = _KEY_CACHE.get(self._cache_key())
        if cached is not None:
            return cached
        try:
            resp = self.session.get(self.url + "/provisioners", timeout=TIMEOUT, verify=self.verify)
        except requests.RequestException as e:
            raise StepCAError("step-ca unreachable: %s" % type(e).__name__) from None
        if not resp.ok:
            raise StepCAError("step-ca /provisioners failed: %s" % _msg(resp))
        enc = None
        for p in _json(resp).get("provisioners") or []:
            if not isinstance(p, dict):
                continue
            if p.get("type") == "JWK" and p.get("name") == self.provisioner:
                enc = p.get("encryptedKey")
                break
        if not enc:
            raise StepCAError("JWK provisioner %r not found on step-ca" % self.provisioner)
        try:
            token = jwe.JWE()
            token.deserialize(enc)
            token.decrypt(jwk.JWK.from_password(self._password))
            key = jwk.JWK.from_json(token.payload.decode())
        except Exception:
            raise StepCAError("could not decrypt the provisioner key (wrong password?)") from None
        if "kid" not in key:
            key["kid"] = key.thumbprint()
        _KEY_CACHE[self._cache_key()] = key
        return key

    def token(self, subject, audience, sans=None, extra=None):
        key = self.provisioner_key()
        now = int(time.time())
        claims = {
            "iss": self.provisioner,
            "aud": audience,
            "sub": subject,
            "sans": list(sans if sans is not None else [subject]),
            "iat": now,
            "nbf": now,
            "exp": now + TOKEN_LIFETIME,
            "jti": secrets.token_hex(16),
        }
        claims.update(extra or {})
        alg = {"P-256": "ES256", "P-384": "ES384", "P-521": "ES512"}.get(key.get("crv"), "ES256")
        t = jwt.JWT(header={"alg": alg, "kid": key["kid"], "typ": "JWT"}, claims=claims)
        t.make_signed_token(key)
        return t.serialize()

    def _post(self, path, body):
        try:
            resp = self.session.post(self.url + path, json=body, timeout=TIMEOUT, verify=self.verify)
        except requests.RequestException as e:
            raise StepCAError("step-ca unreachable: %s" % type(e).__name__) from None
        if not resp.ok:
            raise StepCAError(_msg(resp))
        return resp

    # -- operations ---------------------------------------------------------
    def sign(self, csr_pem, not_after, usages):
        try:
            csr = x509.load_pem_x509_csr(csr_pem.encode())
            cn = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            subject = cn[0].value if cn else ""
            sans = []
            try:
                san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                sans = [str(v) for v in san.get_values_for_type(x509.DNSName)]
                sans += [str(v) for v in san.get_values_for_type(x509.IPAddress)]
                sans += san.get_values_for_type(x509.RFC822Name)
                sans += san.get_values_for_type(x509.UniformResourceIdentifier)
            except x509.ExtensionNotFound:
                pass
        except ValueError:
            raise StepCAError("invalid CSR") from None
        subject = subject or (sans[0] if sans else "")
        if not subject:
            raise StepCAError("CSR has no common name or SANs")
        if not_after.tzinfo is not None:
            not_after = not_after.astimezone(timezone.utc)
        ott = self.token(subject, self.url + "/1.0/sign", sans or [subject], {"certsUsage": list(usages)})
        resp = self._post("/1.0/sign", {
            "csr": csr_pem,
            "ott": ott,
            "notAfter": not_after.strftime("%Y-%m-%dT%H:%M:%SZ"),
        })
        data = _json(resp)
        crt = data.get("crt")
        if not crt:
            raise StepCAError("step-ca returned no certificate")
        chain = data.get("certChain")
        if isinstance(chain, list):
            chain = "\n".join(c.strip() for c in chain)
        elif not chain:
            chain = "\n".join(x.strip() for x in (crt, data.get("ca", "")) if x)
        return crt, chain

    def revoke(self, serial_dec, reason_code, reason):
        serial_dec = str(serial_dec)
        ott = self.token(serial_dec, self.url + "/1.0/revoke", [serial_dec])
        self._post("/1.0/revoke", {
            "serial": serial_dec,
            "ott": ott,
            "reasonCode": int(reason_code),
            "reason": reason or "",
            "passive": True,
        })


# -- keys, CSRs, p12 ---------------------------------------------------------
def generate_key(kind):
    if kind == "ec":
        return ec.generate_private_key(ec.SECP256R1())
    if kind == "rsa":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    raise ValueError("unknown key kind: %s" % kind)


def _san_entry(value):
    kind, _, rest = value.partition(":")
    kind = kind.lower()
    if kind in ("dns", "ip", "email", "uri") and rest:
        value = rest
    else:
        kind = None
    if kind is None:
        try:
            kind = "ip" if ipaddress.ip_address(value) else "dns"
        except ValueError:
            kind = "dns"
    if kind == "ip":
        return x509.IPAddress(ipaddress.ip_address(value))
    if kind == "email":
        return x509.RFC822Name(value)
    if kind == "uri":
        return x509.UniformResourceIdentifier(value)
    return x509.DNSName(value)


def make_csr(key, common_name, sans):
    entries = [_san_entry(s.strip()) for s in sans if s and s.strip()]
    cn = x509.DNSName(common_name)
    if common_name and cn not in entries:
        entries.insert(0, cn)
    alg = hashes.SHA256()
    b = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    )
    if entries:
        b = b.add_extension(x509.SubjectAlternativeName(entries), critical=False)
    return b.sign(key, alg).public_bytes(serialization.Encoding.PEM).decode()


def export_p12(key, cert_pem, chain_pem, password, legacy, friendly_name):
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    chain = []
    if chain_pem:
        for c in x509.load_pem_x509_certificates(chain_pem.encode()):
            if c != cert:
                chain.append(c)
    if legacy:
        enc = (
            serialization.PrivateFormat.PKCS12.encryption_builder()
            .kdf_rounds(2048)
            .key_cert_algorithm(PBES.PBESv1SHA1And3KeyTripleDESCBC)
            .hmac_hash(hashes.SHA1())
            .build(password)
        )
    else:
        enc = serialization.BestAvailableEncryption(password)
    return pkcs12.serialize_key_and_certificates(friendly_name.encode(), key, cert, chain, enc)


_CONS = "bcdfghjklmnprstvwyz"
_VOW = "aeiou"
_ALNUM = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # 32 symbols, no look-alikes


def _word():
    return "".join(secrets.choice(_CONS) + secrets.choice(_VOW) for _ in range(3))


def make_password():
    """word-XXXX-word-NN: ~19.9*2 + 20 + 6.6 = ~66 bits."""
    code = "".join(secrets.choice(_ALNUM) for _ in range(4))
    return "%s-%s-%s-%02d" % (_word(), code, _word(), secrets.randbelow(100))
