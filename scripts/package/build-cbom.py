#!/usr/bin/env python3
# =============================================================================
# CRYPTOGRAPHIC BILL OF MATERIALS  (CycloneDX 1.6, ECMA-424)
# =============================================================================
# Every cryptographic asset the system holds or relies on, as CycloneDX
# "cryptographic-asset" components, built from the canonical inventory and
# carrying its signal_id. An asset that is an inventory component (a KMS key,
# the TLS certificate, a distribution's TLS policy) has that component's ID as
# its bom-ref, as the SBOM's packages do, so a finding or a migration plan can
# join the two.
#
# Sources, each named in the asset's properties:
#   inventory   ksi-signal.json: KMS key spec and usage, a distribution's TLS
#               policy (scripts/package/build-ksi-signal.py reads them from Terraform)
#   live        the certificate the site serves, read over TLS at build time
#   register    data/crypto-assets.json: what neither can show (the TLS policy's
#               cipher suites, the CI token and keyless-signing algorithms), each
#               with its source and the date it was checked
#   modules     data/cds/offering.json: which validated module holds the keys
#
# Quantum: each algorithm carries nistQuantumSecurityLevel (0 for RSA and
# elliptic-curve algorithms, which Shor's algorithm breaks), and each asset a
# samaydlette:quantum-vulnerable property derived from the algorithms it uses.
#
# Metadata only. The build fails if any asset carries a value field, if a
# reference does not resolve, or if an algorithm, key spec or TLS policy is not
# in the register: an unknown cannot be published as known. What is not
# covered is listed in the document itself.
#
#   build-cbom.py --ksi-signal ksi-signal.json --output cbom.json [--cert-der served.der]
# =============================================================================

import argparse
import json
import socket
import ssl
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
from _common import commit as _commit, fedramp_id  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
REGISTER = REPO / "data" / "crypto-assets.json"
OFFERING = REPO / "data" / "cds" / "offering.json"
SYSTEM_PROFILE = REPO / "data" / "system-profile.json"
SITE_HOST = "samaydlette.com"
NS = "samaydlette:"

# DER object identifiers, as hex of the OID's content bytes.
KEY_OIDS = {"2a864886f70d010101": "rsa", "2a8648ce3d0201": "ec"}
CURVE_OIDS = {"2a8648ce3d030107": "ecdsa-p256-sha256", "2b81040022": "ecdsa-p384-sha384"}
SIG_OIDS = {"2a864886f70d01010b": "rsa-pkcs1v15-sha256", "2a8648ce3d040302": "ecdsa-p256-sha256",
            "2a8648ce3d040303": "ecdsa-p384-sha384"}


def _fail(msg):
    raise SystemExit(f"::error::CBOM: {msg} (fail-closed)")


# --- the served certificate --------------------------------------------------

def _tlv(b, i):
    """(tag, content start, content end) of the DER element at i."""
    tag, n = b[i], b[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(b[i:i + k], "big")
        i += k
    return tag, i, i + n


def _children(b, start, end):
    out, i = [], start
    while i < end:
        tag, s, e = _tlv(b, i)
        out.append((tag, s, e))
        i = e
    return out


def parse_certificate(der):
    """The served certificate's key algorithm and size, and its signature algorithm."""
    _, s, e = _tlv(der, 0)
    cert = _children(der, s, e)
    tbs = _children(der, cert[0][1], cert[0][2])
    if tbs[0][0] == 0xA0:  # explicit version
        tbs = tbs[1:]
    spki = _children(der, tbs[5][1], tbs[5][2])
    alg = _children(der, spki[0][1], spki[0][2])
    kind = KEY_OIDS.get(der[alg[0][1]:alg[0][2]].hex())
    if kind == "rsa":
        bits = der[spki[1][1] + 1:spki[1][2]]  # skip the unused-bits byte
        _, ks, ke = _tlv(bits, 0)
        n = _children(bits, ks, ke)[0]
        size = int.from_bytes(bits[n[1]:n[2]], "big").bit_length()
        key = f"rsa-{size}"
    elif kind == "ec":
        key = CURVE_OIDS.get(der[alg[1][1]:alg[1][2]].hex())
        size = {"ecdsa-p256-sha256": 256, "ecdsa-p384-sha384": 384}.get(key)
    else:
        key, size = None, None
    sig_alg = _children(der, cert[1][1], cert[1][2])
    sig = SIG_OIDS.get(der[sig_alg[0][1]:sig_alg[0][2]].hex())
    return {"key_kind": kind, "key_algorithm": key, "key_size": size, "signature_algorithm": sig}


def fetch_certificate(host, timeout=15):
    """The certificate the site serves, verified against the system trust store, and its parsed fields."""
    ctx = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=timeout) as raw, ctx.wrap_socket(raw, server_hostname=host) as tls:
        der, info = tls.getpeercert(binary_form=True), tls.getpeercert()
    return der, info


def _name(rdns):
    return ", ".join(f"{k}={v}" for rdn in rdns or () for k, v in rdn)


def _cert_time(s):
    return datetime.strptime(s, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc).isoformat()


# --- the document ------------------------------------------------------------

def _props(**kv):
    return [{"name": NS + k.replace("_", "-"), "value": v if isinstance(v, str) else json.dumps(v)}
            for k, v in kv.items() if v is not None]


class Bom:
    def __init__(self, register):
        self.reg = register
        self.algs = register["algorithms"]
        self.components, self.deps, self.used = [], {}, []

    def alg(self, key):
        if key not in self.algs:
            _fail(f"algorithm {key!r} is not in data/crypto-assets.json")
        if key not in self.used:
            self.used.append(key)
        return "crypto:alg:" + key

    def quantum(self, keys):
        return any(self.algs[k]["nistQuantumSecurityLevel"] == 0 for k in keys)

    def add(self, ref, name, crypto, uses, depends, **props):
        self.components.append({"type": "cryptographic-asset", "bom-ref": ref, "name": name,
                                "cryptoProperties": crypto,
                                "properties": _props(quantum_vulnerable=self.quantum(uses), **props)})
        self.deps[ref] = sorted(set(depends))

    def algorithm_components(self):
        out = []
        for k in self.used:
            a = dict(self.algs[k])
            name = a.pop("name")
            out.append({"type": "cryptographic-asset", "bom-ref": "crypto:alg:" + k, "name": name,
                        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": a},
                        "properties": _props(quantum_vulnerable=a["nistQuantumSecurityLevel"] == 0)})
        return out


def kms_module(offering):
    for m in offering.get("cryptographic_modules", []):
        if "KMS" in m.get("module", "") and m.get("cmvp", {}).get("status") == "validated":
            return m
    return None


def build(signal, register, offering, cert, now, commit):
    bom = Bom(register)
    comps = signal.get("components", [])
    by_id = {c["component_id"]: c for c in comps}
    module = kms_module(offering)
    gaps = []

    for c in comps:
        if c.get("type") != "kms_key":
            continue
        a = c.get("attributes", {})
        spec = a.get("key_spec")
        if spec is None:
            gaps.append(f"{c['component_id']}: the inventory does not record its key spec")
            continue
        s = register["kms_key_specs"].get(spec)
        if s is None:
            _fail(f"{c['component_id']}: key spec {spec!r} is not in data/crypto-assets.json")
        ref = bom.alg(s["algorithm"])
        crypto = {"assetType": "related-crypto-material",
                  "relatedCryptoMaterialProperties": {"type": s["type"], "algorithmRef": ref, "size": s["size"],
                                                      "state": "active"}}
        if module:
            crypto["relatedCryptoMaterialProperties"]["securedBy"] = {
                "mechanism": f"{module['module']}: {module['validation']}"}
        bom.add(c["component_id"], a.get("tf_name") or c["component_id"], crypto, [s["algorithm"]], [ref],
                source="inventory", inventory_component=c["component_id"], key_spec=spec,
                key_usage=a.get("key_usage"), key_rotation=a.get("key_rotation"), use=a.get("function"))

    certs = [c for c in comps if c.get("type") == "tls_certificate"]
    cert_ref, cert_kind, cert_algs = None, None, []
    if cert is None:
        gaps.append("the served certificate could not be read, so its algorithms are not recorded")
    elif len(certs) != 1:
        gaps.append(f"the inventory has {len(certs)} TLS certificates; the served one is not attributed")
    else:
        parsed, info = cert
        if not parsed["key_algorithm"] or not parsed["signature_algorithm"]:
            _fail(f"the served certificate's algorithms are not recognised: {parsed}")
        cert_kind = parsed["key_kind"]
        cert_algs = [parsed["key_algorithm"], parsed["signature_algorithm"]]
        cert_ref = certs[0]["component_id"]
        key_ref = bom.alg(parsed["key_algorithm"])
        sig_ref = bom.alg(parsed["signature_algorithm"])
        bom.add("crypto:tls-public-key", f"{SITE_HOST} TLS public key",
                {"assetType": "related-crypto-material",
                 "relatedCryptoMaterialProperties": {"type": "public-key", "algorithmRef": key_ref,
                                                     "size": parsed["key_size"], "state": "active"}},
                [parsed["key_algorithm"]], [key_ref], source="live", inventory_component=cert_ref)
        bom.add(cert_ref, f"{SITE_HOST} TLS certificate",
                {"assetType": "certificate",
                 "certificateProperties": {"subjectName": _name(info.get("subject")),
                                           "issuerName": _name(info.get("issuer")),
                                           "notValidBefore": _cert_time(info["notBefore"]),
                                           "notValidAfter": _cert_time(info["notAfter"]),
                                           "signatureAlgorithmRef": sig_ref,
                                           "subjectPublicKeyRef": "crypto:tls-public-key",
                                           "certificateFormat": "X.509"}},
                [parsed["key_algorithm"], parsed["signature_algorithm"]],
                [sig_ref, "crypto:tls-public-key"], source="live", inventory_component=cert_ref)

    for c in comps:
        if c.get("type") != "cdn_distribution":
            continue
        policy = c.get("attributes", {}).get("tls_min_version")
        if policy is None:
            gaps.append(f"{c['component_id']}: the inventory does not record its TLS policy")
            continue
        p = register["tls_policies"].get(policy)
        if p is None:
            _fail(f"{c['component_id']}: TLS policy {policy!r} is not in data/crypto-assets.json")
        usable, offered_only = {}, []
        for suite, algs in p["cipher_suites"].items():
            auth = "rsa" if "-RSA-" in suite else "ec" if "-ECDSA-" in suite else None
            if auth and cert_kind and auth != cert_kind:
                offered_only.append(suite)
            else:
                usable[suite] = algs
        for version in p["versions"]:
            suites = {s: a for s, a in usable.items() if (s.startswith("TLS_") == (version == "1.3"))}
            kex = p.get("key_exchange", {}).get(version)
            if not kex:
                _fail(f"TLS policy {policy!r} records no key exchange for TLS {version}")
            uses = sorted({a for algs in suites.values() for a in algs} | set(kex) | set(cert_algs))
            ref = f"crypto:tls{version}:{c['component_id']}"
            proto = {"type": "tls", "version": version,
                     "cipherSuites": [{"name": s, "algorithms": [bom.alg(x) for x in a]} for s, a in suites.items()]}
            if cert_ref:
                proto["cryptoRefArray"] = [cert_ref]
            bom.add(ref, f"TLS {version} served by {c['component_id']}",
                    {"assetType": "protocol", "protocolProperties": proto}, uses,
                    [bom.alg(x) for x in uses] + ([cert_ref] if cert_ref else []),
                    source="inventory+register", inventory_component=c["component_id"], tls_policy=policy,
                    key_exchange=kex, quantum_safe_key_exchange_offered=any(
                        register["algorithms"][k]["nistQuantumSecurityLevel"] > 0 for k in kex),
                    key_exchange_note=p.get("key_exchange_note"),
                    policy_source=p["source"], checked_on=p["checked_on"],
                    suites_in_policy_not_usable_with_this_certificate=offered_only or None)

    for d in register["declared"]:
        if d.get("component") and d["component"] not in by_id:
            gaps.append(f"{d['bom_ref']}: its component {d['component']} is not in the inventory")
        ref = bom.alg(d["algorithm"])
        bom.add(d["bom_ref"], d["name"],
                {"assetType": "related-crypto-material",
                 "relatedCryptoMaterialProperties": {"type": d["type"], "algorithmRef": ref, "size": d["size"]}},
                [d["algorithm"]], [ref], source="register", inventory_component=d.get("component"),
                use=d["use"], evidence=d["source"], checked_on=d["checked_on"])

    assets = bom.components
    vulnerable = [x["bom-ref"] for x in assets
                  if any(p["name"] == NS + "quantum-vulnerable" and p["value"] == "true" for p in x["properties"])]
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, f"{signal['signal_id']}/{commit}")),
        "version": 1,
        "metadata": {
            "timestamp": now.isoformat(),
            "component": {"type": "application", "bom-ref": signal.get("system_id", "system"), "name": SITE_HOST},
            "properties": _props(signal_id=signal["signal_id"], commit=commit, fedramp_id=fedramp_id(SYSTEM_PROFILE),
                                 assets=len(assets), quantum_vulnerable_assets=len(vulnerable),
                                 gaps=gaps, not_covered=register["not_covered"]),
        },
        "components": bom.algorithm_components() + assets,
        "dependencies": [{"ref": r, "dependsOn": d} for r, d in bom.deps.items()],
    }
    check(doc)
    return doc


def check(doc):
    refs = {c["bom-ref"] for c in doc["components"]}

    def walk(x, path):
        if isinstance(x, dict):
            for k, v in x.items():
                if k == "value" and path.endswith("relatedCryptoMaterialProperties"):
                    _fail(f"an asset carries a value at {path}: the CBOM records metadata only")
                walk(v, f"{path}.{k}")
        elif isinstance(x, list):
            for v in x:
                walk(v, path)

    walk(doc["components"], "components")
    for d in doc["dependencies"]:
        for r in [d["ref"], *d["dependsOn"]]:
            if r not in refs:
                _fail(f"dependency {r!r} has no component")
    for c in doc["components"]:
        cp = c["cryptoProperties"]
        for r in (cp.get("relatedCryptoMaterialProperties", {}).get("algorithmRef"),
                  cp.get("certificateProperties", {}).get("signatureAlgorithmRef"),
                  cp.get("certificateProperties", {}).get("subjectPublicKeyRef")):
            if r and r not in refs:
                _fail(f"{c['bom-ref']} references {r!r}, which has no component")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Build the Cryptographic Bill of Materials (CycloneDX 1.6).")
    ap.add_argument("--ksi-signal", required=True)
    ap.add_argument("--output", required=True)
    ap.add_argument("--register", default=str(REGISTER))
    ap.add_argument("--offering", default=str(OFFERING))
    ap.add_argument("--cert-der", help="read the served certificate from this file instead of the live site")
    ap.add_argument("--cert-info", help="with --cert-der: a JSON file of getpeercert() fields")
    a = ap.parse_args(argv)
    signal = json.loads(Path(a.ksi_signal).read_text())
    register = json.loads(Path(a.register).read_text())
    offering = json.loads(Path(a.offering).read_text())
    cert = None
    try:
        if a.cert_der:
            der, info = Path(a.cert_der).read_bytes(), json.loads(Path(a.cert_info).read_text())
        else:
            der, info = fetch_certificate(SITE_HOST)
        cert = (parse_certificate(der), info)
    except (OSError, ssl.SSLError, ValueError, IndexError) as e:
        print(f"::warning::CBOM: the served certificate was not read ({type(e).__name__}); recorded as a gap")
    doc = build(signal, register, offering, cert, datetime.now(timezone.utc), _commit())
    Path(a.output).write_text(json.dumps(doc, indent=2) + "\n")
    meta = {p["name"]: p["value"] for p in doc["metadata"]["properties"]}
    print(f"CBOM: {meta[NS + 'assets']} assets, {meta[NS + 'quantum-vulnerable-assets']} quantum-vulnerable, "
          f"gaps {meta[NS + 'gaps']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
