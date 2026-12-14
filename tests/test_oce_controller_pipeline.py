"""Keep the controller's full-container variant in sync with release checks."""

from pathlib import Path

import yaml


PIPELINES = Path(__file__).resolve().parents[1] / "pipelines"


def test_controller_inherits_full_container_pipeline():
    standard = (PIPELINES / "full-container.yaml").read_text()
    # The builder needs the original lockfile and the augmented prefetch output.
    standard = standard.replace(
        "$(tasks.prefetch-dependencies.results.SOURCE_ARTIFACT)",
        "$(tasks.clone-repository.results.SOURCE_ARTIFACT)",
    )
    controller = yaml.safe_load((PIPELINES / "full-container-oce-controller.yaml").read_text())["spec"]
    tasks = controller["tasks"]
    prepare = next(task for task in tasks if task["name"] == "prefetch-controller-store")
    inputs = {param["name"]: param["value"] for param in prepare["params"]}
    assert inputs["SOURCE_ARTIFACT"] == "$(tasks.clone-repository.results.SOURCE_ARTIFACT)"
    assert inputs["PREFETCH_ARTIFACT"] == "$(tasks.prefetch-dependencies.results.PREFETCH_ARTIFACT)"
    # The prefetch producer and Buildah consumer advance together because
    # their artifact mount and environment-file conventions must match.
    expected = yaml.safe_load(standard)["spec"]
    for name in ("prefetch-dependencies", "build-container"):
        base = next(t for t in expected["tasks"] if t["name"] == name)
        actual = next(t for t in tasks if t["name"] == name)
        if name == "build-container":
            # Only Buildah consumes the store. Source packaging needs the Hermeto archives.
            prefetch = next(p for p in base["params"] if p["name"] == "PREFETCH_ARTIFACT")
            prefetch["value"] = "$(tasks.prefetch-controller-store.results.PREFETCH_ARTIFACT)"
        bundle = next(p for p in actual["taskRef"]["params"] if p["name"] == "bundle")
        original = next(p for p in base["taskRef"]["params"] if p["name"] == "bundle")
        assert bundle["value"].split(":")[0] == original["value"].split(":")[0]
        assert "@sha256:" in bundle["value"]
        original["value"] = bundle["value"]
    tasks.remove(prepare)
    assert controller == expected
