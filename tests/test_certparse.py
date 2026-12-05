import pytest
from cryptography.hazmat.primitives import hashes, serialization

from certs.certparse import CertParseError, info_from_x509, parse_certs, parse_csr, weak
from tests import pki


@pytest.fixture(scope="module")
def ca():
    return pki.make_ca("Test CA")


def test_pem_bundle_two_certs(ca):
    _, a = pki.make_leaf(ca, "a.example", ["a.example"])
    _, b = pki.make_leaf(ca, "b.example", ["b.example"])
    infos = parse_certs(pki.pem(a) + pki.pem(b))
    assert len(infos) == 2
    assert infos[0].sha256 != infos[1].sha256
    assert infos[0].pem.startswith("-----BEGIN CERTIFICATE-----")


def test_sans_normalised_and_sorted(ca):
    _, c = pki.make_leaf(ca, "x", ["B.example", "10.0.0.1"])
    assert info_from_x509(c).sans == ("dns:b.example", "ip:10.0.0.1")


def test_key_type_and_eku(ca):
    _, c = pki.make_leaf(ca, "x", ["x.example"])
    i = info_from_x509(c)
    assert i.key_type == "EC P-256"
    assert i.eku == ("serverAuth",)
    assert i.common_name == "x"
    assert not i.is_ca
    assert i.aki and i.ski
    assert i.not_before.tzinfo is None
    assert info_from_x509(ca[1]).is_ca


def test_der_and_p12_public_only(ca):
    key, c = pki.make_leaf(ca, "x", ["x.example"])
    assert len(parse_certs(pki.der(c))) == 1
    infos = parse_certs(pki.make_p12(key, c, [ca[1]], b"pw"), b"pw")
    assert len(infos) == 2
    priv = key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).hex()
    assert priv not in repr(infos)
    assert "PRIVATE" not in repr(infos)


def test_p12_wrong_password_raises(ca):
    key, c = pki.make_leaf(ca, "x", ["x.example"])
    with pytest.raises(CertParseError):
        parse_certs(pki.make_p12(key, c, [], b"pw"), b"nope")


def test_garbage_raises():
    with pytest.raises(CertParseError):
        parse_certs(b"hello")


def test_csr_info_and_bad_signature():
    data = pki.make_csr("svc.example", ["svc.example", "10.0.0.5"])
    info = parse_csr(data)
    assert info.signature_valid is True
    assert info.common_name == "svc.example"
    assert info.sans == ("dns:svc.example", "ip:10.0.0.5")
    assert info.key_type == "RSA 2048"
    with pytest.raises(CertParseError):
        parse_csr(b"hello")


def test_weak_rsa1024(ca):
    _, c = pki.make_leaf(ca, "x", ["x.example"], key="rsa1024")
    assert weak(info_from_x509(c)) is True
    _, ok = pki.make_leaf(ca, "y", ["y.example"])
    assert weak(info_from_x509(ok)) is False


def test_csr_tampered_signature_is_invalid():
    from cryptography import x509

    der = x509.load_pem_x509_csr(pki.make_csr("svc.example", ["svc.example"])).public_bytes(
        serialization.Encoding.DER
    )
    bad = der[:-1] + bytes([der[-1] ^ 0xFF])  # signature is the last element of the DER
    assert parse_csr(bad).signature_valid is False


def test_csr_post_load_failure_is_certparseerror(monkeypatch):
    import certs.certparse as cp

    def boom(_pub):
        raise ValueError("unsupported key")

    monkeypatch.setattr(cp, "_key_type", boom)
    with pytest.raises(CertParseError):
        parse_csr(pki.make_csr("svc.example", ["svc.example"]))
