"""Issue (CSR or generated key) and revoke. Generated keys and p12 passwords exist only in the POST response."""
import base64
import io
import logging
import re
import zipfile
from datetime import date, datetime, timedelta, timezone

from cryptography.hazmat.primitives import serialization
from flask import Blueprint, abort, current_app, flash, make_response, redirect, render_template, request, url_for

from .. import audit, issuer
from ..certparse import CertParseError, parse_certs, parse_csr
from ..extensions import db
from ..inventory import upsert_certificate
from ..models import Certificate, FormNonce, utcnow

bp = Blueprint("issue", __name__)
log = logging.getLogger(__name__)

LIFETIMES = {"24h": timedelta(hours=24), "30d": timedelta(days=30), "90d": timedelta(days=90), "1y": timedelta(days=365)}
LIFETIME_LABELS = [("24h", "24 h"), ("30d", "30 days"), ("90d", "90 days"), ("1y", "1 year"), ("until", "Until…")]
REVOKE_REASONS = {0: "unspecified", 1: "keyCompromise", 3: "affiliationChanged", 4: "superseded", 5: "cessationOfOperation"}
MAX_SANS = 50
NONCE_KEEP = timedelta(days=2)


class FormError(Exception):
    pass


def _clean(name, limit=255):
    return (request.form.get(name) or "").replace("\x00", "").strip()[:limit]


def _config_cap() -> date | None:
    """ISSUING_CA_NOT_AFTER, or None (with a warning) when it can't be read."""
    raw = current_app.config.get("ISSUING_CA_NOT_AFTER") or "2031-10-28"
    try:
        return raw if isinstance(raw, date) else date.fromisoformat(str(raw))
    except ValueError:
        log.warning("ISSUING_CA_NOT_AFTER %r is not a YYYY-MM-DD date; ignoring the configured cap", str(raw)[:30])
        return None


def _cap() -> date | None:
    """Latest allowed expiry: the earlier of the config value and the issuing intermediate's not_after
    (learned from the chain step-ca returned). None = no cap known."""
    caps = [c for c in (_config_cap(), current_app.extensions.get("certs_intermediate_not_after")) if c]
    return min(caps) if caps else None


def _learn_intermediate(chain_pem: str) -> None:
    """Remember the earliest expiry among the non-root CA certificates in a step-ca chain."""
    try:
        cas = [i for i in parse_certs(chain_pem.encode()) if i.is_ca and i.issuer_dn != i.subject_dn]
    except CertParseError:
        return
    if not cas:
        return
    end = min(i.not_after for i in cas).date()
    current_app.extensions["certs_intermediate_not_after"] = end
    cfg = _config_cap()
    if cfg and end < cfg:
        log.warning("the issuing CA expires on %s, before ISSUING_CA_NOT_AFTER (%s); capping lifetimes at the earlier date", end, cfg)


def _store_issuing_cas(chain_pem: str, leaf_sha256: str) -> None:
    """Put the CA certificates of step-ca's returned chain into the inventory (source stepca), so the
    detail page can build leaf + intermediate. The caller commits."""
    try:
        infos = parse_certs(chain_pem.encode())
    except CertParseError:
        return
    for i in infos:
        if i.is_ca and i.sha256 != leaf_sha256:
            upsert_certificate(i, "stepca")


def _fmt(d: date) -> str:
    return d.strftime("%d.%m.%Y")


def _stepca():
    try:
        return issuer.StepCA.from_config(current_app), None
    except issuer.StepCAError as e:
        return None, "step-ca issuing isn't configured yet. %s." % str(e).rstrip(".")


def _new_nonce() -> str:
    import secrets

    n = secrets.token_urlsafe(24)
    db.session.add(FormNonce(nonce=n))
    db.session.execute(db.delete(FormNonce).where(FormNonce.created_at < utcnow() - NONCE_KEEP))
    db.session.commit()
    return n


def _consume_nonce(n: str) -> str | None:
    """Atomically mark the nonce used. Returns None on success, else the reason ('used' / 'unknown')."""
    res = db.session.execute(
        db.update(FormNonce).where(FormNonce.nonce == n, FormNonce.used_at.is_(None)).values(used_at=utcnow())
    )
    db.session.commit()
    if res.rowcount == 1:
        return None
    return "used" if db.session.scalar(db.select(FormNonce.id).where(FormNonce.nonce == n)) else "unknown"


def _recent():
    return db.session.scalars(
        db.select(Certificate).where(Certificate.issued_by_app.is_(True)).order_by(Certificate.id.desc()).limit(5)
    ).all()


def _render_form(mode, values=None, error=None, notice=None, ca_error=None, status=200):
    if ca_error is None:
        _, ca_error = _stepca()
    cap = _cap()
    resp = make_response(render_template(
        "issue.html", mode=mode, v=values or {}, error=error, notice=notice, ca_error=ca_error, nonce=_new_nonce(),
        lifetimes=LIFETIME_LABELS, recent=_recent(), cap=_fmt(cap) if cap else None,
        cap_iso=cap.isoformat() if cap else "", today=date.today().isoformat(),
    ), status)
    resp.headers["Cache-Control"] = "no-store"
    return resp


@bp.get("/issue")
def form():
    mode = "csr" if request.args.get("mode") == "csr" else "generate"
    return _render_form(mode)


def _parse_names():
    cn = _clean("common_name", 253)
    # "ip: 10.0.0.1" -> "ip:10.0.0.1" (make_csr doesn't trim after the prefix)
    sans = [re.sub(r"^(dns|ip|email|uri):\s+", lambda m: m.group(1) + ":", s.strip(), flags=re.I)
            for s in re.split(r"[\n,]", request.form.get("sans") or "") if s.strip()][:MAX_SANS + 1]
    if len(sans) > MAX_SANS:
        raise FormError("Too many names: the limit is %d." % MAX_SANS)
    if not cn:
        raise FormError("Enter a common name.")
    return cn, [s[:255] for s in sans]


def _parse_lifetime():
    choice = _clean("lifetime", 10) or "90d"
    cap = _cap()
    cap_dt = datetime(cap.year, cap.month, cap.day, 23, 59, 59, tzinfo=timezone.utc) if cap else None
    now = datetime.now(timezone.utc).replace(microsecond=0)
    if choice == "until":
        try:
            d = date.fromisoformat(_clean("until_date", 10))
        except ValueError:
            raise FormError("Choose the date the certificate should be valid until.") from None
        if cap and d > cap:
            raise FormError("The issuing CA expires on %s, so a certificate can't be valid beyond that date." % _fmt(cap))
        end = datetime(d.year, d.month, d.day, 23, 59, 59, tzinfo=timezone.utc)
        if end <= now:
            raise FormError("The valid-until date must be in the future.")
        return choice, min(end, cap_dt) if cap_dt else end
    if choice not in LIFETIMES:
        raise FormError("Choose a lifetime.")
    end = now + LIFETIMES[choice]
    return choice, min(end, cap_dt) if cap_dt else end


def _fail(mode, msg, status=200):
    values = {k: v for k, v in request.form.items() if k not in ("nonce", "csr_text")}
    values["csr_text"] = (request.form.get("csr_text") or "")[:20000]
    return _render_form(mode, values, error=msg, status=status)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _file_stem(cn):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", cn).strip("._") or "certificate"


@bp.post("/issue")
def submit():
    mode = "csr" if request.form.get("mode") == "csr" else "generate"
    ca, ca_error = _stepca()
    if ca is None:
        return _fail(mode, ca_error)
    try:
        usages = [u for u, f in (("server", "usage_server"), ("client", "usage_client")) if request.form.get(f)]
        if not usages:
            raise FormError("Choose at least one use: server or client.")
        lifetime, not_after = _parse_lifetime()
        key = csr_pem = password = None
        key_type = download = None
        if mode == "generate":
            cn, sans = _parse_names()
            key_type = _clean("key_type", 5)
            if key_type not in ("ec", "rsa"):
                raise FormError("Choose a key type.")
            download = _clean("download", 5)
            if download not in ("pem", "p12"):
                raise FormError("Choose how to download the files.")
            try:
                key = issuer.generate_key(key_type)
                csr_pem = issuer.make_csr(key, cn, sans)
            except ValueError:
                raise FormError("A name isn't valid. Check the common name and the SANs (prefixes: dns:, ip:, email:, uri:).") from None
        else:
            upload = request.files.get("csr_file")
            data = upload.read(1_048_577) if upload and upload.filename else (request.form.get("csr_text") or "").encode()
            if not data.strip():
                raise FormError("Paste a certificate request or choose a file.")
            info = parse_csr(data)
            if not info.signature_valid:
                raise FormError("The signature on that request is invalid, so it can't be issued.")
            if not info.common_name and not info.sans:
                raise FormError("The request has no common name or names.")
            csr_pem, key_type = info.pem, info.key_type
    except CertParseError as e:
        return _fail(mode, str(e))
    except FormError as e:
        return _fail(mode, str(e))

    why = _consume_nonce(request.form.get("nonce", "")[:64])
    if why == "used":
        return _render_form(mode, notice=(
            "This form was already submitted. If a certificate was issued it's in Activity; the key isn't shown again. Start a new request below."))
    if why == "unknown":
        return _fail(mode, "This form has expired. Check the details and submit again.")

    try:
        crt, chain = ca.sign(csr_pem, not_after.astimezone(timezone.utc), usages)
        cert_info = parse_certs(crt.encode())[0]
    except (issuer.StepCAError, CertParseError, IndexError, ValueError, KeyError, TypeError) as e:
        # the traceback holds no key or password: those never reach an exception message (see issuer.py)
        log.warning("issue: step-ca sign failed (%s)", type(e).__name__, exc_info=True)
        return _fail(mode, "step-ca could not issue the certificate: %s" % (str(e) or "unexpected response"))

    _learn_intermediate(chain)
    _store_issuing_cas(chain, cert_info.sha256)
    cert = upsert_certificate(cert_info, "stepca", provisioner=current_app.config.get("STEPCA_PROVISIONER") or "certs-app",
                              issued_by_app=True)
    audit.record("issue", cert, {"mode": mode, "key_type": key_type, "usage": usages, "lifetime": lifetime,
                                 "download": download})
    db.session.commit()

    if mode == "csr":
        flash("Certificate issued.", "ok")
        return redirect(url_for("inventory.certificate", cid=cert.id))

    stem = _file_stem(cert_info.common_name or cert_info.sha256[:12])
    if download == "p12":
        legacy = bool(request.form.get("legacy_p12"))
        password = issuer.make_password()
        p12 = issuer.export_p12(key, crt, chain, password.encode(), legacy, stem)
        file = {"name": stem + ".p12", "mime": "application/x-pkcs12", "data": _b64(p12), "legacy": legacy}
    else:
        key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr(stem + ".crt", crt.strip() + "\n")
            z.writestr(stem + "-chain.pem", chain.strip() + "\n")
            z.writestr(stem + ".key", key_pem)
        file = {"name": stem + "-pem.zip", "mime": "application/zip", "data": _b64(buf.getvalue()), "legacy": False}
    resp = make_response(render_template("issue_result.html", c=cert, file=file, password=password, key_type=key_type))
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Pragma"] = "no-cache"
    return resp


@bp.post("/certificates/<int:cid>/revoke")
def revoke(cid: int):
    c = db.session.get(Certificate, cid) or abort(404)
    if not c.issued_by_app or c.revoked_at is not None:
        abort(400)
    try:
        code = int(request.form.get("reason_code", ""))
    except ValueError:
        abort(400)
    if code not in REVOKE_REASONS:
        abort(400)
    ca, ca_error = _stepca()
    if ca is None:
        flash(ca_error, "error")
        return redirect(url_for("inventory.certificate", cid=cid))
    try:
        ca.revoke(str(int(c.serial_hex, 16)), code, REVOKE_REASONS[code])
    except issuer.StepCAError as e:
        flash("step-ca could not revoke it: %s" % e, "error")
        return redirect(url_for("inventory.certificate", cid=cid))
    c.revoked_at = utcnow()
    c.revoked_reason = REVOKE_REASONS[code]
    audit.record("revoke", c, {"reason_code": code, "reason": REVOKE_REASONS[code]})
    db.session.commit()
    flash("Revoked. step-ca publishes no CRL or OCSP here, so services keep accepting it until it expires; revocation blocks renewal.", "ok")
    return redirect(url_for("inventory.certificate", cid=cid))
