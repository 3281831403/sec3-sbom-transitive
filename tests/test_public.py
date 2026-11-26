import json

from sbomt.build import (
    check_coverage,
    expand_transitive,
    index_components,
    parse_manifest,
    sbom_batch,
    trace_origin,
)

HASH_A = "sha256:" + "a" * 64
HASH_B = "sha256:" + "b" * 64
HASH_C = "sha256:" + "c" * 64


def _component(name, version, digest=HASH_A):
    return {"name": name, "version": version, "hash": digest}


def test_parse_manifest_records_dependency_chain():
    doc = {
        "components": [
            _component("app", "1.0.0", HASH_A),
            _component("lib-a", "1.0.0", HASH_B),
            _component("lib-b", "1.0.0", HASH_C),
        ],
        "dependencies": {
            "app@1.0.0": ["lib-a@1.0.0"],
            "lib-a@1.0.0": ["lib-b@1.0.0"],
        },
    }

    manifest = parse_manifest(json.dumps(doc))

    assert [item["name"] for item in manifest["components"]] == [
        "app",
        "lib-a",
        "lib-b",
    ]
    assert manifest["dependencies"]["app@1.0.0"] == ["lib-a@1.0.0"]
    assert trace_origin(manifest["dependencies"], "lib-b@1.0.0") == [
        "app@1.0.0",
        "lib-a@1.0.0",
    ]


def test_expand_transitive_covers_entire_chain():
    deps = {
        "app@1.0.0": ["lib-a@1.0.0"],
        "lib-a@1.0.0": ["lib-b@1.0.0"],
        "lib-b@1.0.0": ["lib-c@1.0.0"],
    }

    expanded = expand_transitive(deps, "app@1.0.0")

    assert expanded == {"lib-a@1.0.0", "lib-b@1.0.0", "lib-c@1.0.0"}


def test_index_keeps_same_name_versions():
    manifest = {
        "components": [
            _component("lib", "1.0.0", HASH_A),
            _component("lib", "2.0.0", HASH_B),
        ]
    }

    indexed = index_components(manifest)

    assert set(indexed) == {("lib", "1.0.0"), ("lib", "2.0.0")}
    assert indexed[("lib", "1.0.0")]["hash"] == HASH_A
    assert indexed[("lib", "2.0.0")]["hash"] == HASH_B


def test_check_coverage_reports_unlisted_component():
    manifest = {"components": [_component("base", "1.0.0", HASH_A)]}
    image = {
        "components": [
            _component("base", "1.0.0", HASH_A),
            _component("rogue", "9.9.9", HASH_B),
        ]
    }

    uncovered = check_coverage(manifest, image)

    assert [
        (item["name"], item["version"]) for item in uncovered
    ] == [("rogue", "9.9.9")]


def test_sbom_batch_keeps_images_independent():
    pairs = [
        (
            "image-a",
            {"components": [_component("lib-a", "1.0.0", HASH_A)]},
            {"components": [_component("lib-a", "1.0.0", HASH_A)]},
        ),
        (
            "image-b",
            {"components": [_component("lib-b", "2.0.0", HASH_B)]},
            {"components": [_component("lib-b", "2.0.0", HASH_B)]},
        ),
    ]

    results = sbom_batch(pairs)
    empty = {"uncovered": [], "hash_problems": []}

    assert results["image-a"] == empty
    assert results["image-b"] == empty