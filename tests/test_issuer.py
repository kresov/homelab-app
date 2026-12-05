import json
from datetime import datetime, timezone

import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from jwcrypto import jwe, jwk, jwt

from certs import issuer
from certs.issuer import StepCA, StepCAError, StepCANotConfigured
from tests import pki

URL = "https://ca.test:9000"
PASSWORD = "provisioner-pw"


class FakeResp:
    def __init__(self, status=200, body=None):
        self.status_code = status
        self._body = body if body is not None else {}
        self.text = json.dumps(self._body)

    @property
    def ok(self):
        return 200 <= self.status_code < 300

    def json(self):
        return self._body


@pytest.fixture
def provisioner():
    key = jwk.JWK.generate(kty="EC", crv="P-256")
    key["kid"] = key.thumbprint()
    token = jwe.JWE(
        key.export_private().encode(),
        json.dumps({"alg": "PBES2-HS256+A128KW", "enc": "A256GCM", "cty": "jwk+json", "p2c": 600000}),
    )
    token.add_recipient(jwk.JWK.from_password(PASSWORD))
    return key, token.serialize(compact=True)


@pytest.fixture
def stub(monkeypatch, provisioner):
    key, enc = provisioner
    calls = {"get": [], "post": []}
    replies = {}

    def get(self, url, **kw):
        calls["get"].append((url, kw))
        return FakeResp(200, {"provisioners": [
            {"type": "ACME", "name": "certs-app"},
            {"type": "JWK", "name": "other", "encryptedKey": "x"},
            {"type": "JWK", "name": "certs-app", "key": key.export_public(as_dict=True),
             "encryptedKey": enc},
        ], "nextCursor": ""})

    def post(self, url, **kw):
        calls["post"].append((url, kw))
        return replies.get(url, FakeResp(200, {}))

    monkeypatch.setattr(requests.Session, "get", get)
    monkeypatch.setattr(requests.Session, "post", post)
    calls["replies"] = replies
    return calls


def make_ca(**over):
    cfg = dict(url=URL, provisioner="certs-app", password=PASSWORD, root=True)
    cfg.update(over)
    return StepCA(**cfg)


def decode(tok, key):
    t = jwt.JWT(jwt=tok, key=jwk.JWK(**key.export_public(as_dict=True)))
    return json.loads(t.header), json.loads(t.claims)


def test_provisioner_key_decrypts(stub, provisioner):
    key, _ = provisioner
    ca = make_ca()
    got = ca.provisioner_key()
    assert got.thumbprint() == key.thumbprint()
    assert got.has_private
    ca.provisioner_key()
    assert len(stub["get"]) == 1  # cached
    assert stub["get"][0][0] == URL + "/provisioners"


def test_token_claims(stub, provisioner):
    key, _ = provisioner
    ca = make_ca()
    tok = ca.token("host.example", URL + "/1.0/sign", sans=["host.example"], extra={"certsUsage": ["clientAuth"]})
    header, claims = decode(tok, key)
    assert header["alg"] == "ES256" and header["kid"] == key["kid"]
    assert claims["iss"] == "certs-app"
    assert claims["aud"] == URL + "/1.0/sign"
    assert claims["sub"] == "host.example"
    assert claims["sans"] == ["host.example"]
    assert claims["certsUsage"] == ["clientAuth"]
    assert claims["exp"] - claims["nbf"] == 300
    assert claims["jti"] != decode(ca.token("a", "b"), key)[1]["jti"]


def test_sign_posts_csr_and_returns_chain(stub):
    ca_pair = pki.make_ca("Test CA")
    csr = pki.make_csr("svc.example", ["svc.example", "10.0.0.5"]).decode()
    stub["replies"][URL + "/1.0/sign"] = FakeResp(
        201, {"crt": "CERT", "ca": "CA", "certChain": ["CERT", "CA"]})
    # certChain may be a list of pems
    cert, chain = make_ca().sign(csr, datetime(2027, 1, 2, 3, 4, 5, tzinfo=timezone.utc), ["clientAuth"])
    assert cert == "CERT" and chain == "CERT\nCA"
    url, kw = stub["post"][0]
    assert url == URL + "/1.0/sign"
    body = kw["json"]
    assert body["csr"] == csr and body["notAfter"] == "2027-01-02T03:04:05Z"
    key = make_ca().provisioner_key()
    header, claims = decode(body["ott"], key)
    assert claims["aud"].endswith("/1.0/sign")
    assert claims["certsUsage"] == ["clientAuth"]
    assert claims["sub"] == "svc.example"
    assert sorted(claims["sans"]) == ["10.0.0.5", "svc.example"]


def test_sign_error_message_surfaces(stub):
    stub["replies"][URL + "/1.0/sign"] = FakeResp(400, {"message": "bad csr thing"})
    with pytest.raises(StepCAError, match="bad csr thing"):
        make_ca().sign(pki.make_csr("a.example", ["a.example"]).decode(),
                       datetime(2027, 1, 1), ["serverAuth"])


def test_revoke_token_subject_is_serial(stub):
    ca = make_ca()
    ca.revoke("12345", 1, "key compromise")
    url, kw = stub["post"][0]
    assert url == URL + "/1.0/revoke"
    body = kw["json"]
    assert body["serial"] == "12345" and body["reasonCode"] == 1
    assert body["reason"] == "key compromise" and body["passive"] is True
    _, claims = decode(body["ott"], ca.provisioner_key())
    assert claims["sub"] == "12345" and claims["aud"] == URL + "/1.0/revoke"


def test_revoke_error(stub):
    stub["replies"][URL + "/1.0/revoke"] = FakeResp(500, {"message": "nope"})
    with pytest.raises(StepCAError, match="nope"):
        make_ca().revoke("1", 0, "")


def test_wrong_password_is_clear_error(stub):
    with pytest.raises(StepCAError) as e:
        make_ca(password="hunter2xx").provisioner_key()
    assert "hunter2xx" not in str(e.value)


def test_network_error_is_stepcaerror(monkeypatch):
    def boom(self, url, **kw):
        raise requests.ConnectionError("down")
    monkeypatch.setattr(requests.Session, "get", boom)
    with pytest.raises(StepCAError):
        make_ca().provisioner_key()


def test_not_configured(app):
    app.config["STEPCA_PROVISIONER_PASSWORD"] = None
    with pytest.raises(StepCANotConfigured):
        StepCA.from_config(app)
    app.config["STEPCA_PROVISIONER_PASSWORD"] = "x"
    app.config["STEPCA_URL"] = ""
    with pytest.raises(StepCANotConfigured):
        StepCA.from_config(app)
    app.config["STEPCA_URL"] = URL
    assert isinstance(StepCA.from_config(app), StepCA)


def test_legacy_p12_roundtrip():
    ca = pki.make_ca("T")
    key, leaf = pki.make_leaf(ca, "x.example", ["x.example"], key="rsa")
    pw = b"secret-pw"
    for legacy in (True, False):
        data = issuer.export_p12(key, pki.pem(leaf).decode(), pki.pem(ca[1]).decode(), pw, legacy, "x.example")
        k, c, extra = pkcs12.load_key_and_certificates(data, pw)
        assert c.subject == leaf.subject and len(extra) == 1
        assert k.private_numbers() == key.private_numbers()
    legacy_data = issuer.export_p12(key, pki.pem(leaf).decode(), "", pw, True, "x")
    assert b"\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x01\x03" in legacy_data  # pbeWithSHA1And3-KeyTripleDES-CBC


def test_generate_key_and_password():
    assert issuer.generate_key("ec").curve.name == "secp256r1"
    assert issuer.generate_key("rsa").key_size == 2048
    with pytest.raises(ValueError):
        issuer.generate_key("dsa")
    pws = {issuer.make_password() for _ in range(50)}
    assert len(pws) == 50
    import re
    assert all(re.fullmatch(r"[a-z]+-[A-Z0-9]{4}-[a-z]+-\d{2}", p) for p in pws)


def test_make_csr_adds_cn_as_san():
    key = issuer.generate_key("ec")
    csr = x509.load_pem_x509_csr(issuer.make_csr(key, "cn.example", ["ip:10.0.0.1", "email:a@b.c", "uri:https://x/y"]).encode())
    san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "cn.example" in san.get_values_for_type(x509.DNSName)
    assert [str(i) for i in san.get_values_for_type(x509.IPAddress)] == ["10.0.0.1"]
    assert san.get_values_for_type(x509.RFC822Name) == ["a@b.c"]
    assert san.get_values_for_type(x509.UniformResourceIdentifier) == ["https://x/y"]
    assert csr.is_signature_valid
    csr2 = x509.load_pem_x509_csr(issuer.make_csr(key, "cn.example", ["dns:cn.example", "other.example"]).encode())
    names = csr2.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    assert names.count("cn.example") == 1 and "other.example" in names


class BadJsonResp(FakeResp):
    def json(self):
        raise ValueError("not json")


def test_sign_non_json_response_is_stepcaerror(stub):
    stub["replies"][URL + "/1.0/sign"] = BadJsonResp(200)
    with pytest.raises(StepCAError, match="unexpected response"):
        make_ca().sign(pki.make_csr("a.example", ["a.example"]).decode(), datetime(2027, 1, 1), ["serverAuth"])


def test_provisioners_non_json_is_stepcaerror(monkeypatch):
    monkeypatch.setattr(requests.Session, "get", lambda self, url, **kw: BadJsonResp(200))
    with pytest.raises(StepCAError, match="unexpected response"):
        make_ca().provisioner_key()


def test_provisioner_key_decrypted_once_across_instances(stub, monkeypatch):
    n = []
    real = jwe.JWE.decrypt
    monkeypatch.setattr(jwe.JWE, "decrypt", lambda self, *a, **k: (n.append(1), real(self, *a, **k))[1])
    a, b = make_ca(), make_ca()
    assert a.provisioner_key().thumbprint() == b.provisioner_key().thumbprint()
    assert len(n) == 1 and len(stub["get"]) == 1


def test_key_cache_is_per_password(stub):
    make_ca().provisioner_key()
    with pytest.raises(StepCAError):
        make_ca(password="another").provisioner_key()
