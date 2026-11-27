"""Manifest parsing and transitive SBOM verification helpers."""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from typing import Any


def _normalize_component(raw: Mapping[str, Any]) -> dict[str, Any]:
    version_value = raw.get("version", "")
    version = "" if version_value is None else str(version_value).strip()
    digest_value = raw.get("hash")
    digest = None if digest_value is None else str(digest_value).strip()
    direct_value = raw.get("direct", True)
    if isinstance(direct_value, str):
        direct = direct_value.strip().lower() not in {"false", "0", "no"}
    else:
        direct = bool(direct_value)
    return {
        "name": str(raw.get("name", "") or "").strip(),
        "version": version,
        "hash": digest,
        "direct": direct,
    }


def _component_list(manifest: Any) -> list[Mapping[str, Any]]:
    if isinstance(manifest, Mapping):
        raw = manifest.get("components", [])
    elif isinstance(manifest, (list, tuple)):
        raw = list(manifest)
    else:
        raw = []
    if not isinstance(raw, (list, tuple)):
        return []
    return [item for item in raw if isinstance(item, Mapping)]


def _component_id(name: str, version: str) -> str:
    return f"{name}@{version}" if version else name


def _string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, Iterable):
        return [str(item) for item in value]
    return [str(value)]


def _normalize_dependencies(raw: Any) -> dict[str, list[str]]:
    dependencies: dict[str, list[str]] = {}
    if isinstance(raw, Mapping):
        for parent, children in raw.items():
            dependencies.setdefault(str(parent), []).extend(_string_list(children))
        return dependencies
    if isinstance(raw, (list, tuple)):
        for edge in raw:
            if isinstance(edge, Mapping):
                parent = edge.get("from", edge.get("parent"))
                child = edge.get("to", edge.get("child"))
                if parent is None or child is None:
                    continue
                dependencies.setdefault(str(parent), []).append(str(child))
            elif isinstance(edge, (list, tuple)) and len(edge) == 2:
                dependencies.setdefault(str(edge[0]), []).append(str(edge[1]))
    return dependencies


def parse_manifest(doc: Any) -> dict[str, Any]:
    """Parse a JSON document or mapping into components and dependency edges."""
    if isinstance(doc, (bytes, bytearray)):
        doc = doc.decode("utf-8")
    if isinstance(doc, str):
        if not doc.strip():
            return {"components": [], "dependencies": {}}
        doc = json.loads(doc)
    if isinstance(doc, (list, tuple)):
        payload = list(doc)
    elif isinstance(doc, Mapping):
        payload = dict(doc)
    else:
        raise TypeError("manifest document must be JSON text, a mapping, or a list")

    if isinstance(payload, list):
        raw_components = payload
        raw_dependencies: Any = {}
    else:
        raw_components = payload.get("components", payload.get("entries", []))
        raw_dependencies = payload.get("dependencies", payload.get("edges", {}))

    if not isinstance(raw_components, (list, tuple)):
        raw_components = []

    components = [
        _normalize_component(item)
        for item in raw_components
        if isinstance(item, Mapping)
    ]
    dependencies = _normalize_dependencies(raw_dependencies)

    for item in raw_components:
        if not isinstance(item, Mapping):
            continue
        inline = item.get("dependencies")
        if inline is None:
            continue
        parent = _component_id(
            str(item.get("name", "") or "").strip(),
            "" if item.get("version") is None else str(item.get("version")).strip(),
        )
        dependencies.setdefault(parent, []).extend(_string_list(inline))

    return {"components": components, "dependencies": dependencies}


def expand_transitive(deps: Mapping[str, list[str]], root: str) -> set[str]:
    """Expand every dependency reachable from root, excluding root itself.

    Traversal is depth-first and keeps a visited set so diamond dependencies
    are returned once and dependency cycles terminate instead of looping.
    """
    found: set[str] = set()
    visited: set[str] = {root}
    stack: list[str] = [root]
    while stack:
        node = stack.pop()
        for child in deps.get(node, []):
            if child in visited:
                continue
            visited.add(child)
            found.add(child)
            stack.append(child)
    return found


def index_components(manifest: Any) -> dict[Any, dict[str, Any]]:
    """Index components by their ``(name, version)`` identity.

    Two releases of the same package are different entries and must never
    overwrite each other.
    """
    indexed: dict[Any, dict[str, Any]] = {}
    for item in _component_list(manifest):
        component = _normalize_component(item)
        indexed[(component["name"], component["version"])] = component
    return indexed


def check_coverage(manifest: Any, image: Any) -> list[dict[str, str]]:
    """Return image components that are absent from the manifest.

    The invariant is one-directional: every component actually present in
    the image must be listed in the manifest at the same name and version.
    Results preserve the image's component order.
    """
    manifest_index = index_components(manifest)
    problems: list[dict[str, str]] = []
    for item in _component_list(image):
        component = _normalize_component(item)
        identity = (component["name"], component["version"])
        if identity not in manifest_index:
            problems.append(
                {"name": component["name"], "version": component["version"]}
            )
    return problems


def _hashes_match(expected: Any, actual: Any) -> bool:
    if not expected:
        return True
    if not actual:
        return False
    # The entire digest has to agree; a shared prefix is not evidence of
    # identity (the trailing bytes may still differ).
    return str(expected) == str(actual)


def check_hashes(manifest: Any, artifacts: Any) -> list[dict[str, Any]]:
    """Check every manifest digest against the corresponding artifact digest."""
    artifact_index = index_components(artifacts)
    problems: list[dict[str, Any]] = []
    for item in _component_list(manifest):
        component = _normalize_component(item)
        identity = (component["name"], component["version"])
        if not component["hash"]:
            # Every entry must record its own content hash; an unrecorded
            # hash is a compliance failure rather than a skipped check.
            problems.append(
                {
                    "name": component["name"],
                    "version": component["version"],
                    "reason": "missing hash",
                }
            )
            continue
        artifact = artifact_index.get(identity)
        if artifact is None:
            problems.append(
                {
                    "name": component["name"],
                    "version": component["version"],
                    "reason": "missing artifact",
                }
            )
            continue
        if not _hashes_match(component["hash"], artifact.get("hash")):
            problems.append(
                {
                    "name": component["name"],
                    "version": component["version"],
                    "reason": "hash mismatch",
                    "expected": component["hash"],
                    "actual": artifact.get("hash"),
                }
            )
    return problems


def trace_origin(deps: Mapping[str, list[str]], component: str) -> list[str]:
    """Return the components that introduce the target, nearest last.

    The result is the full ancestor chain rather than just the direct
    parent: for ``app -> lib-a -> lib-b``, tracing ``lib-b`` yields
    ``["app", "lib-a"]``. When several dependency paths introduce the
    component, every ancestor is included and duplicates are collapsed
    while preserving first (root-most) order. Dependency cycles terminate.
    """

    def _walk(node: str, path_guard: set[str]) -> list[str]:
        parents = [
            parent for parent, children in deps.items() if node in children
        ]
        chain: list[str] = []
        for parent in parents:
            if parent in path_guard:
                continue
            chain.extend(_walk(parent, path_guard | {parent}))
            chain.append(parent)
        return chain

    return list(dict.fromkeys(_walk(component, {component})))


def validate_manifest(manifest: Any) -> list[str]:
    """Return validation issues found in the manifest."""
    issues: list[str] = []
    seen: set[tuple[str, str]] = set()
    for item in _component_list(manifest):
        component = _normalize_component(item)
        name = component["name"]
        version = component["version"]
        identity = (name, version)
        if identity in seen:
            issues.append(f"duplicate: {name}=={version}")
        seen.add(identity)
        if not version:
            issues.append(f"missing version: {name}=={version}")
        if not component["hash"]:
            issues.append(f"missing hash: {name}=={version}")
    return issues


def sbom_batch(pairs: Any) -> dict[Any, dict[str, Any]]:
    """Compare several image manifests in one call.

    Every triple is independent: the third item is that image's own
    component/artifact inventory and is never shared with another image.
    """
    results: dict[Any, dict[str, Any]] = {}
    for image, manifest, components in pairs:
        results[image] = {
            "uncovered": check_coverage(manifest, components),
            "hash_problems": check_hashes(manifest, components),
        }
    return results