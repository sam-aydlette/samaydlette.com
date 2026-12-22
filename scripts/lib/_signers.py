#!/usr/bin/env python3
"""Read the signer register: which workflow identities may have signed the published evidence.

    _signers.py REGISTER identity NAME...   the identity of each signer named, one per line
    _signers.py REGISTER issuer             the certificate issuer every signer shares
    _signers.py REGISTER env                NAME_SIGNER_IDENTITY=... and CERT_OIDC_ISSUER=..., for $GITHUB_ENV

The caller passes the register's path: this library names no repository path. Fail-closed: an identity that is not a
workflow file of a GitHub repository on main, an unknown signer name or an unreadable register exits non-zero, so a
verifier is never left with an empty or loose pin. Stdlib only.
"""

import json
import re
import sys
from pathlib import Path

ISSUER = "https://token.actions.githubusercontent.com"
IDENTITY = re.compile(r"https://github\.com/[A-Za-z0-9-]+/[A-Za-z0-9._-]+/\.github/workflows/[a-z0-9-]+\.yml@refs/heads/main")


def load(path):
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
        signers = doc["signers"]
        if doc["schema"] != "signers/1" or doc["issuer"] != ISSUER or not signers:
            raise ValueError("unexpected schema or issuer, or no signers")
        for name, identity in signers.items():
            if not re.fullmatch(r"[a-z]+", name) or not IDENTITY.fullmatch(identity):
                raise ValueError(f"signer {name!r} is not pinned to a workflow on main")
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise SystemExit(f"::error::signer register {path}: {e} (fail-closed)") from None
    return doc


def identity(doc, name):
    if name not in doc["signers"]:
        raise SystemExit(f"::error::signer register: no signer named {name!r} (fail-closed)")
    return doc["signers"][name]


def accepted(doc, artifact):
    """The signers whose identity may be on a published artifact's signature (`artifact` is a freshness-register entry
    with its layer): the layer that owns it when a deploy publishes it, the nightly when it refreshes it. An artifact
    both publish carries whichever signed it last. None for one no workflow publishes."""
    by = artifact["published_by"]
    names = [artifact["layer"]] if "deploy" in by else []
    if "nightly" in by:
        names.append("nightly")
    # Until the cutover deploy (SCN-2026-078), what is live still carries the retired signer.
    if "deploy" in by and "retired" in doc["signers"]:
        names.append("retired")
    for n in names:
        identity(doc, n)
    return names


def main(argv):
    if len(argv) < 2 or argv[1] not in ("identity", "issuer", "env") or (argv[1] == "identity") != (len(argv) > 2):
        print("usage: _signers.py REGISTER identity NAME... | issuer | env", file=sys.stderr)
        return 2
    doc = load(argv[0])
    if argv[1] == "identity":
        print("\n".join([identity(doc, n) for n in argv[2:]]))
    elif argv[1] == "issuer":
        print(doc["issuer"])
    else:
        for name, value in doc["signers"].items():
            print(f"{name.upper()}_SIGNER_IDENTITY={value}")
        print(f"CERT_OIDC_ISSUER={doc['issuer']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
