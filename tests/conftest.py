"""Mark each test with the layer of its folder (layers.json): system, package or trust.

`pytest -m package` runs one layer's tests; `make check-system`, `make check-package` and `make check-trust` run
each folder, and `make check` runs all three."""

from pathlib import Path

LAYERS = ("system", "package", "trust")
HERE = Path(__file__).resolve().parent


def pytest_configure(config):
    for layer in LAYERS:
        config.addinivalue_line("markers", f"{layer}: a test of the {layer} layer (tests/{layer}/)")


def pytest_collection_modifyitems(items):
    for item in items:
        rel = Path(str(item.path)).resolve().relative_to(HERE)
        if rel.parts and rel.parts[0] in LAYERS:
            item.add_marker(rel.parts[0])
