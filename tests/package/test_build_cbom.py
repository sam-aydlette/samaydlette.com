"""The Cryptographic Bill of Materials (scripts/package/build-cbom.py)."""

import copy
import datetime as dt
import hashlib
import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from jsonschema import Draft7Validator
from referencing import Registry, Resource

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("build_cbom", REPO / "scripts" / "package" / "build-cbom.py")
cb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cb)

CDX = REPO / "infrastructure" / "schemas" / "cyclonedx-1.6"
REGISTER = json.loads((REPO / "data" / "crypto-assets.json").read_text())
OFFERING = json.loads((REPO / "data" / "cds" / "offering.json").read_text())
NOW = datetime(2026, 12, 18, tzinfo=timezone.utc)


def signal(**over):
    comps = [
        {"component_id": "aws::kms_key::at_rest", "type": "kms_key",
         "attributes": {"tf_name": "at_rest", "key_spec": "SYMMETRIC_DEFAULT", "key_usage": "ENCRYPT_DECRYPT"}},
        {"component_id": "aws::kms_key::runtime_signing", "type": "kms_key",
         "attributes": {"tf_name": "runtime_signing", "key_spec": "ECC_NIST_P256", "key_usage": "SIGN_VERIFY"}},
        {"component_id": "aws::tls_certificate::website", "type": "tls_certificate", "attributes": {}},
        {"component_id": "aws::cdn_distribution::website", "type": "cdn_distribution",
         "attributes": {"tls_min_version": "TLSv1.2_2021"}},
        {"component_id": "ext::github-oidc", "type": "external_service", "attributes": {}},
        {"component_id": "ext::sigstore-fulcio", "type": "external_service", "attributes": {}},
    ]
    s = {"signal_id": "00000000-0000-4000-8000-000000000000", "system_id": "urn:test", "components": comps}
    s.update(over)
    return s


def served(kind="rsa"):
    """A throwaway self-signed certificate standing in for the one the site serves."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048) if kind == "rsa" \
        else ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.test")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(dt.datetime(2026, 1, 1)).not_valid_after(dt.datetime(2027, 1, 1))
            .sign(key, hashes.SHA256()))
    from cryptography.hazmat.primitives.serialization import Encoding
    der = cert.public_bytes(Encoding.DER)
    info = {"subject": [[["commonName", "example.test"]]], "issuer": [[["commonName", "example.test"]]],
            "notBefore": "Jan  1 00:00:00 2026 GMT", "notAfter": "Jan  1 00:00:00 2027 GMT"}
    return cb.parse_certificate(der), info


def build(sig=None, register=None, cert="default"):
    return cb.build(sig or signal(), register or REGISTER, OFFERING, served() if cert == "default" else cert,
                    NOW, "0" * 40)


def comp(doc, ref):
    return next(c for c in doc["components"] if c["bom-ref"] == ref)


def prop(c, name):
    return next((p["value"] for p in c["properties"] if p["name"] == "samaydlette:" + name), None)


def test_the_vendored_schemas_are_the_pinned_ones():
    src = json.loads((CDX / "SOURCES.json").read_text())
    for f, meta in src["files"].items():
        assert hashlib.sha256((CDX / f).read_bytes()).hexdigest() == meta["sha256"], f


def test_the_bill_of_materials_is_valid_cyclonedx_1_6():
    load = lambda f: json.loads((CDX / f).read_text())  # noqa: E731
    reg = Registry().with_resources([(f"http://cyclonedx.org/schema/{f}", Resource.from_contents(load(f)))
                                     for f in ("spdx.schema.json", "jsf-0.82.schema.json")])
    errors = list(Draft7Validator(load("bom-1.6.schema.json"), registry=reg).iter_errors(build()))
    assert errors == [], [e.message for e in errors[:3]]


def test_inventory_assets_keep_their_component_ids_and_the_signal():
    doc = build()
    refs = {c["bom-ref"] for c in doc["components"]}
    assert {"aws::kms_key::at_rest", "aws::kms_key::runtime_signing", "aws::tls_certificate::website"} <= refs
    meta = {p["name"]: p["value"] for p in doc["metadata"]["properties"]}
    assert meta["samaydlette:signal-id"] == "00000000-0000-4000-8000-000000000000"


def test_quantum_vulnerability_follows_the_algorithms():
    doc = build()
    assert prop(comp(doc, "aws::kms_key::at_rest"), "quantum-vulnerable") == "false"
    assert prop(comp(doc, "aws::kms_key::runtime_signing"), "quantum-vulnerable") == "true"
    assert prop(comp(doc, "crypto:github-oidc-token"), "quantum-vulnerable") == "true"
    assert prop(comp(doc, "crypto:page-digests"), "quantum-vulnerable") == "false"
    assert comp(doc, "crypto:alg:rsa-2048")["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0


def test_only_tls_1_3_offers_quantum_safe_key_exchange():
    doc = build()
    t13 = comp(doc, "crypto:tls1.3:aws::cdn_distribution::website")
    t12 = comp(doc, "crypto:tls1.2:aws::cdn_distribution::website")
    assert prop(t13, "quantum-safe-key-exchange-offered") == "true"
    assert prop(t12, "quantum-safe-key-exchange-offered") == "false"
    # Authentication still rests on the RSA certificate, so neither is quantum-safe overall.
    assert prop(t13, "quantum-vulnerable") == "true"


def test_cipher_suites_follow_the_served_certificate():
    rsa_doc = build()
    t12 = comp(rsa_doc, "crypto:tls1.2:aws::cdn_distribution::website")["cryptoProperties"]["protocolProperties"]
    assert all("-RSA-" in s["name"] for s in t12["cipherSuites"])
    ec_doc = build(cert=served("ec"))
    t12 = comp(ec_doc, "crypto:tls1.2:aws::cdn_distribution::website")["cryptoProperties"]["protocolProperties"]
    assert all("-ECDSA-" in s["name"] for s in t12["cipherSuites"])
    assert comp(ec_doc, "crypto:tls-public-key")["cryptoProperties"]["relatedCryptoMaterialProperties"][
        "algorithmRef"] == "crypto:alg:ecdsa-p256-sha256"


def test_the_served_rsa_key_size_is_read_from_the_certificate():
    parsed, _ = served()
    assert parsed == {"key_kind": "rsa", "key_algorithm": "rsa-2048", "key_size": 2048,
                      "signature_algorithm": "rsa-pkcs1v15-sha256"}


def test_a_value_field_stops_the_build():
    """Known-bad: the CBOM records metadata, never key material."""
    doc = build()
    comp(doc, "aws::kms_key::at_rest")["cryptoProperties"]["relatedCryptoMaterialProperties"]["value"] = "AAAA"
    with pytest.raises(SystemExit, match="metadata only"):
        cb.check(doc)


@pytest.mark.parametrize("change,msg", [
    (lambda s, r: s["components"][0]["attributes"].update(key_spec="HMAC_512"), "key spec 'HMAC_512'"),
    (lambda s, r: s["components"][3]["attributes"].update(tls_min_version="TLSv1_2016"), "TLS policy 'TLSv1_2016'"),
    (lambda s, r: r["declared"][0].update(algorithm="md5"), "algorithm 'md5'"),
])
def test_an_unknown_cannot_be_published_as_known(change, msg):
    s, r = signal(), copy.deepcopy(REGISTER)
    change(s, r)
    with pytest.raises(SystemExit, match=msg):
        build(s, r)


def test_what_cannot_be_read_is_a_gap_not_a_guess():
    s = signal()
    del s["components"][1]["attributes"]["key_spec"]
    doc = build(s, cert=None)
    gaps = json.loads(next(p["value"] for p in doc["metadata"]["properties"] if p["name"] == "samaydlette:gaps"))
    assert any("runtime_signing" in g for g in gaps) and any("certificate could not be read" in g for g in gaps)
    assert not any(c["bom-ref"] == "aws::kms_key::runtime_signing" for c in doc["components"])


def test_every_reference_resolves():
    doc = build()
    refs = {c["bom-ref"] for c in doc["components"]}
    for d in doc["dependencies"]:
        assert d["ref"] in refs and set(d["dependsOn"]) <= refs


def test_the_inventory_records_the_facts_the_cbom_reads():
    """scripts/system/collect-inventory.py carries a key's spec and usage and a distribution's TLS policy."""
    kspec = importlib.util.spec_from_file_location("ksi_cbom", REPO / "scripts" / "system" / "collect-inventory.py")
    ksi = importlib.util.module_from_spec(kspec)
    kspec.loader.exec_module(ksi)

    def res(tf_type, name, values):
        return {"address": f"{tf_type}.{name}", "mode": "managed", "type": tf_type, "name": name, "values": values}

    state = {"values": {"root_module": {"resources": [
        res("aws_kms_key", "signer", {"arn": "arn:aws:kms:us-east-1:ACCOUNT:key/x", "customer_master_key_spec": "ECC_NIST_P256",
                                      "key_usage": "SIGN_VERIFY", "enable_key_rotation": False}),
        res("aws_cloudfront_distribution", "site", {"arn": "arn:aws:cloudfront::ACCOUNT:distribution/x",
                                                    "viewer_certificate": [{"minimum_protocol_version": "TLSv1.2_2021"}]}),
    ]}}}
    comps = {c["component_id"]: c["attributes"] for c in ksi.build_cloud_components(state, {})}
    key = next(a for cid, a in comps.items() if cid.startswith("aws::kms_key::"))
    cdn = next(a for cid, a in comps.items() if cid.startswith("aws::cdn_distribution::"))
    assert (key["key_spec"], key["key_usage"], key["key_rotation"]) == ("ECC_NIST_P256", "SIGN_VERIFY", False)
    assert cdn["tls_min_version"] == "TLSv1.2_2021"


def test_the_managing_stacks_tls_policy_reaches_the_inventory():
    """The application stack reads the distribution as a data source, which exports no TLS policy; the
    bootstrap stack manages it. The merged entry carries the policy, so the CBOM has no gap for it."""
    kspec = importlib.util.spec_from_file_location("ksi_cbom_merge", REPO / "scripts" / "system" / "collect-inventory.py")
    ksi = importlib.util.module_from_spec(kspec)
    kspec.loader.exec_module(ksi)
    arn = "arn:aws:cloudfront::ACCOUNT:distribution/x"
    app = ksi.build_cloud_components({"values": {"root_module": {"resources": [
        {"address": "data.aws_cloudfront_distribution.website", "mode": "data", "type": "aws_cloudfront_distribution",
         "name": "website", "values": {"arn": arn}}]}}}, {})
    boot = {"values": {"root_module": {"resources": [
        {"address": "aws_cloudfront_distribution.website", "mode": "managed", "type": "aws_cloudfront_distribution",
         "name": "website", "values": {"arn": arn, "viewer_certificate": [{"minimum_protocol_version": "TLSv1.2_2021"}]}}]}}}
    assert "tls_min_version" not in app[0]["attributes"]
    fresh = ksi.build_bootstrap_components(app, state=boot)
    assert fresh == [] and app[0]["attributes"]["tls_min_version"] == "TLSv1.2_2021"
    assert app[0]["attributes"]["managed_by"] == "bootstrap"
