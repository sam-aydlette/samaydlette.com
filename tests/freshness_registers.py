"""The three freshness registers, for tests: read them, merge them, or write the manifest that carries the upstream two."""

import copy
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts" / "lib"))
import _freshness  # noqa: E402

PATHS = {layer: REPO / "infrastructure" / "schemas" / f"freshness-{layer}.json" for layer in _freshness.LAYERS}


def raw(layer):
    return json.loads(PATHS[layer].read_text())


def merged():
    return _freshness.load_freshness_config(*PATHS.values())


def write_manifest(path, change=None):
    """A package manifest reduced to the registers it carries. `change` edits {layer: register} first."""
    regs = {layer: copy.deepcopy(raw(layer)) for layer in ("system", "package")}
    if change:
        change(regs)
    path.write_text(json.dumps({"freshness": [
        {"source": f"infrastructure/schemas/freshness-{layer}.json", "sha256": "0" * 64, "register": r}
        for layer, r in regs.items()]}))
    return path
