import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parent.parent
TASK = ROOT / "tasks" / "acs-scan-diff-resolve.yaml"
PIPELINE = ROOT / "pipelines" / "acs-scan-diff.yaml"
CODE_REVISION = "0123456789abcdef0123456789abcdef01234567"
COMPONENT_SELECTOR = "appstudio.openshift.io/component"


def _register_image(registry, name, architectures=("amd64",)):
    """Register a fake OCI image and return its digest-pinned reference."""
    repo = f"quay.io/example/ai-tenant/{name}"
    if len(architectures) == 1:
        raw = {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"digest": f"sha256:{hashlib.sha256(name.encode()).hexdigest()}"},
            "layers": [{"digest": f"sha256:{hashlib.sha256((name + '-layer').encode()).hexdigest()}"}],
        }
        ref = f"{repo}@sha256:{hashlib.sha256(json.dumps(raw).encode()).hexdigest()}"
        registry[ref] = {
            "raw": raw,
            "config": {"architecture": architectures[0], "os": "linux",
                       "rootfs": {"type": "layers", "diff_ids": []}},
        }
        return ref
    manifests = []
    for arch in architectures:
        digest = hashlib.sha256(f"{name}-{arch}".encode()).hexdigest()
        manifests.append({"digest": f"sha256:{digest}",
                          "platform": {"architecture": arch, "os": "linux"}})
        registry[f"{repo}@sha256:{digest}"] = {
            "config": {"architecture": arch, "os": "linux",
                       "rootfs": {"type": "layers", "diff_ids": []}}}
    raw = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
           "manifests": manifests}
    ref = f"{repo}@sha256:{hashlib.sha256(json.dumps(raw).encode()).hexdigest()}"
    registry[ref] = {"raw": raw}
    return ref


def _platform(arch):
    """Return a Linux platform descriptor object for ``arch``."""
    return {"os": "linux", "architecture": arch}


def _config(arch, os_name="linux"):
    """Return the image configuration skopeo reports for a child manifest."""
    return {"architecture": arch, "os": os_name, "rootfs": {"type": "layers", "diff_ids": []}}


def _register_index(registry, name, children):
    """Register an image index of explicit descriptors and return its pinned ref.

    Each child is ``(arch, descriptor, config)``: ``descriptor`` is merged with
    the child digest (``None`` leaves the descriptor unlabeled) and ``config``
    is what ``skopeo inspect --config`` returns for that child.
    """
    repo = f"quay.io/example/ai-tenant/{name}"
    manifests = []
    for arch, descriptor, config in children:
        digest = "sha256:" + hashlib.sha256(f"{name}-{arch}".encode()).hexdigest()
        manifests.append({"digest": digest, **(descriptor or {})})
        registry[f"{repo}@{digest}"] = {"config": config}
    raw = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
           "manifests": manifests}
    ref = f"{repo}@sha256:{hashlib.sha256(json.dumps(raw).encode()).hexdigest()}"
    registry[ref] = {"raw": raw}
    return ref


def _snapshot(name, application, components, component_label="unrelated-component"):
    """Build a Snapshot fixture whose metadata component label misleads."""
    return {
        "apiVersion": "appstudio.redhat.com/v1beta1",
        "kind": "Snapshot",
        "metadata": {"name": name, "namespace": "ai-tenant",
                     "labels": {COMPONENT_SELECTOR: component_label}},
        "spec": {"application": application,
                 "components": [{"name": component, "containerImage": image}
                                for component, image in components]},
    }


def _child_ref(ref, name, arch):
    """Return the per-architecture child manifest ref of a registered index."""
    return f"{ref.split('@')[0]}@sha256:{hashlib.sha256(f'{name}-{arch}'.encode()).hexdigest()}"


def _run_resolver(tmp_path, env, *, snapshots=(), release=None, releases_by_selector=None, registry=None):
    """Execute the resolver's embedded Python with mocked kubectl/skopeo."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    task = yaml.safe_load(TASK.read_text())
    secret = tmp_path / "components-namespace-pull"
    secret.mkdir()
    (secret / ".dockerconfigjson").write_text("{}")
    namespace_file = tmp_path / "namespace"
    namespace_file.write_text("ai-tenant\n")
    results = tmp_path / "results"
    results.mkdir()
    fixtures = {"snapshot": {s["metadata"]["name"]: s for s in snapshots},
                "releases": releases_by_selector or {}}
    if release is not None:
        fixtures["release"] = {release["metadata"]["name"]: release}
    fixtures_file = tmp_path / "fixtures.json"
    fixtures_file.write_text(json.dumps(fixtures))
    registry_file = tmp_path / "registry.json"
    registry_file.write_text(json.dumps(registry or {}))

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    kubectl = bin_dir / "kubectl"
    kubectl.write_text(f"""#!{sys.executable}
import json
import sys

fixtures = json.load(open({str(fixtures_file)!r}))
args = sys.argv[1:]
if args[:2] == ["get", "releases"]:
    value = fixtures["releases"].get(args[3], [])
    if isinstance(value, str):
        sys.stderr.write(value)
        raise SystemExit(2)
    print(json.dumps({{"items": value}}))
else:
    kind, name = args[1], args[2]
    print(json.dumps(fixtures[kind][name]))
""")
    kubectl.chmod(0o755)
    skopeo = bin_dir / "skopeo"
    skopeo.write_text(f"""#!{sys.executable}
import json
import sys

registry = json.load(open({str(registry_file)!r}))
args = sys.argv[1:]
ref = args[-1][len("docker://"):]
print(json.dumps(registry[ref]["raw" if "--raw" in args else "config"]))
""")
    skopeo.chmod(0o755)

    script = (task["spec"]["steps"][0]["script"]
              .replace("/mnt/components-namespace-pull/.dockerconfigjson", str(secret / ".dockerconfigjson"))
              .replace("/tmp/acs-registry-auth", str(tmp_path / "acs-registry-auth"))
              .replace("/var/run/secrets/kubernetes.io/serviceaccount/namespace", str(namespace_file))
              .replace("/tekton/results", str(results)))
    script_file = tmp_path / "resolver.py"
    script_file.write_text(script)
    environment = os.environ | {
        "CODE_REVISION": CODE_REVISION,
        "RELEASE": "", "RELEASE_PLAN": "", "SNAPSHOT": "", "PROD_RELEASE_PLAN": "",
        "TECH_PREVIEW_PROD_RELEASE_PLAN": "", "TECH_PREVIEW_COMPONENTS": "",
        "ALLOW_NO_PROD_BASELINE": "false",
        "COMPONENT": "", "BASELINE_REF": "", "CANDIDATE_REF": "", "BASELINE_SNAPSHOT": "",
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        **env,
    }
    completed = subprocess.run([sys.executable, str(script_file)], capture_output=True,
                               text=True, env=environment, check=False, timeout=60)
    return completed, {path.name: path.read_text() for path in results.iterdir()}


def _snapshot_pair(registry, baseline_application="my-application",
                   candidate_application="my-application", baseline_component_count=1):
    baseline_ref = _register_image(registry, "baseline-image", ("amd64", "arm64"))
    candidate_ref = _register_image(registry, "candidate-image", ("amd64", "arm64"))
    baseline_components = [("my-component", baseline_ref)]
    if baseline_component_count == 2:
        baseline_components.append(("my-component", baseline_ref))
    snapshots = [
        _snapshot("baseline-snap", baseline_application, baseline_components),
        _snapshot("candidate-snap", candidate_application, [("my-component", candidate_ref)]),
    ]
    return snapshots, baseline_ref, candidate_ref


def _snapshot_mode_env():
    return {"COMPONENT": "my-component", "BASELINE_SNAPSHOT": "baseline-snap",
            "SNAPSHOT": "candidate-snap"}


def _explicit_env(baseline_ref, candidate_ref):
    return {"COMPONENT": "my-component", "BASELINE_REF": baseline_ref,
            "CANDIDATE_REF": candidate_ref}


def _release(name, plan, snapshot, released=True, created="2024-01-01T00:00:00Z"):
    """Build a Release fixture labelled for ``my-component``."""
    return {
        "apiVersion": "appstudio.redhat.com/v1beta1",
        "kind": "Release",
        "metadata": {"name": name, "namespace": "ai-tenant", "creationTimestamp": created,
                     "labels": {COMPONENT_SELECTOR: "my-component"}},
        "spec": {"snapshot": snapshot, "releasePlan": plan},
        "status": {"conditions": [{"type": "Released", "status": "True" if released else "False"}]},
    }


def _prod_selector(plan, component="my-component"):
    return (f"{COMPONENT_SELECTOR}={component},"
            f"release.appstudio.openshift.io/releasePlan={plan}")


def _release_mode_env(**overrides):
    # base-images-stage derives base-images-prod; stage-plan would derive itself.
    return {"RELEASE": "current-release", "RELEASE_PLAN": "base-images-stage",
            "SNAPSHOT": "candidate-snap"} | overrides


def _release_snapshots(registry):
    """Register the candidate plus a baseline image and return their Snapshots."""
    baseline_ref = _register_image(registry, "baseline-image")
    candidate_ref = _register_image(registry, "candidate-image")
    return [
        _snapshot("baseline-snap", "my-application", [("my-component", baseline_ref)]),
        _snapshot("candidate-snap", "my-application", [("my-component", candidate_ref)]),
    ], baseline_ref, candidate_ref


def test_snapshot_pair_mode_selects_exact_component_from_grouped_snapshots(tmp_path):
    registry = {}
    snapshots, baseline_ref, candidate_ref = _snapshot_pair(registry)
    # Grouped snapshots: other components appear alongside the requested one.
    other_baseline = _register_image(registry, "baseline-other")
    other_candidate = _register_image(registry, "candidate-other")
    snapshots[0]["spec"]["components"].insert(
        0, {"name": "grouped-other-component", "containerImage": other_baseline})
    snapshots[1]["spec"]["components"].append(
        {"name": "candidate-other-component", "containerImage": other_candidate})

    completed, results = _run_resolver(tmp_path, _snapshot_mode_env(),
                                       snapshots=snapshots, registry=registry)

    assert completed.returncode == 0, completed.stderr
    assert results["component"] == "my-component"
    assert results["baseline-image"] == baseline_ref
    assert results["candidate-image"] == candidate_ref
    assert results["prev-snapshot"] == "baseline-snap"
    assert results["baseline-release"] == ""
    assert json.loads(results["scan-baseline-refs"]) == [
        {"platform": "linux/amd64", "ref": _child_ref(baseline_ref, "baseline-image", "amd64")},
        {"platform": "linux/arm64", "ref": _child_ref(baseline_ref, "baseline-image", "arm64")},
    ]
    assert [entry["platform"] for entry in json.loads(results["scan-candidate-refs"])] == [
        "linux/amd64", "linux/arm64"]


def test_snapshot_pair_mode_rejects_missing_and_duplicate_component(tmp_path):
    for baseline_count in (0, 2):
        registry = {}
        if baseline_count:
            snapshots, _, _ = _snapshot_pair(registry, baseline_component_count=baseline_count)
        else:
            candidate_ref = _register_image(registry, "candidate-image")
            snapshots = [
                _snapshot("baseline-snap", "my-application", [("other-component", candidate_ref)]),
                _snapshot("candidate-snap", "my-application", [("my-component", candidate_ref)]),
            ]

        completed, _ = _run_resolver(tmp_path / f"case{baseline_count}", _snapshot_mode_env(),
                                     snapshots=snapshots, registry=registry)

        assert completed.returncode != 0
        assert "Expected exactly one my-component entry" in completed.stderr


@pytest.mark.parametrize(
    "env, message",
    [
        ({"BASELINE_SNAPSHOT": "baseline-snap"},
         "Snapshot mode requires component, baseline-snapshot and snapshot"),
        ({"BASELINE_SNAPSHOT": "baseline-snap", "SNAPSHOT": "candidate-snap"},
         "Snapshot mode requires component, baseline-snapshot and snapshot"),
        ({"BASELINE_SNAPSHOT": "baseline-snap", "SNAPSHOT": "candidate-snap",
          "COMPONENT": "my-component", "RELEASE": "some-release"},
         "Snapshot mode requires component, baseline-snapshot and snapshot"),
        ({"BASELINE_SNAPSHOT": "baseline-snap", "SNAPSHOT": "candidate-snap",
          "COMPONENT": "my-component", "RELEASE_PLAN": "some-plan"},
         "Snapshot mode requires component, baseline-snapshot and snapshot"),
        ({"BASELINE_SNAPSHOT": "baseline-snap", "SNAPSHOT": "candidate-snap",
          "COMPONENT": "my-component", "PROD_RELEASE_PLAN": "some-prod-plan"},
         "Snapshot mode requires component, baseline-snapshot and snapshot"),
        ({"BASELINE_SNAPSHOT": "baseline-snap", "SNAPSHOT": "candidate-snap",
          "COMPONENT": "my-component", "TECH_PREVIEW_PROD_RELEASE_PLAN": "some-tp-plan",
          "TECH_PREVIEW_COMPONENTS": "my-component"},
         "Snapshot mode requires component, baseline-snapshot and snapshot"),
        ({"BASELINE_SNAPSHOT": "baseline-snap", "SNAPSHOT": "candidate-snap",
          "COMPONENT": "my-component", "ALLOW_NO_PROD_BASELINE": "true"},
         "Snapshot mode requires component, baseline-snapshot and snapshot"),
        ({"BASELINE_SNAPSHOT": "baseline-snap", "SNAPSHOT": "candidate-snap",
          "COMPONENT": "my-component", "BASELINE_REF": "quay.io/example/a@sha256:" + "0" * 64},
         "Explicit mode requires both image refs and component"),
        ({"BASELINE_SNAPSHOT": "baseline-snap", "SNAPSHOT": "candidate-snap",
          "COMPONENT": "my-component", "CANDIDATE_REF": "quay.io/example/a@sha256:" + "0" * 64},
         "Explicit mode requires both image refs and component"),
        ({"RELEASE": "some-release", "RELEASE_PLAN": "some-plan", "SNAPSHOT": "candidate-snap",
          "BASELINE_SNAPSHOT": "baseline-snap"},
         "Snapshot mode requires component, baseline-snapshot and snapshot"),
    ],
)
def test_snapshot_pair_mode_rejects_partial_and_mixed_inputs(tmp_path, env, message):
    completed, _ = _run_resolver(tmp_path, env)

    assert completed.returncode != 0
    assert message in completed.stderr


def test_snapshot_pair_mode_rejects_identical_snapshots(tmp_path):
    env = {"COMPONENT": "my-component", "BASELINE_SNAPSHOT": "same-snap",
           "SNAPSHOT": "same-snap"}

    completed, _ = _run_resolver(tmp_path, env)

    assert completed.returncode != 0
    assert "identical" in completed.stderr


def test_snapshot_pair_mode_rejects_application_mismatch(tmp_path):
    registry = {}
    snapshots, _, _ = _snapshot_pair(registry, baseline_application="app-one",
                                     candidate_application="app-two")

    completed, _ = _run_resolver(tmp_path, _snapshot_mode_env(),
                                 snapshots=snapshots, registry=registry)

    assert completed.returncode != 0
    assert "different applications" in completed.stderr


def test_unlabeled_linux_descriptor_is_matched_from_its_child_config(tmp_path):
    registry = {}
    baseline_ref = _register_index(registry, "baseline-image", [
        ("amd64", {"platform": _platform("amd64")}, _config("amd64")),
        ("arm64", None, _config("arm64")),
    ])
    candidate_ref = _register_index(registry, "candidate-image", [
        ("amd64", {"platform": _platform("amd64")}, _config("amd64")),
        ("arm64", None, _config("arm64")),
    ])

    completed, results = _run_resolver(
        tmp_path, _explicit_env(baseline_ref, candidate_ref), registry=registry)

    assert completed.returncode == 0, completed.stderr
    assert json.loads(results["scan-baseline-refs"]) == [
        {"platform": "linux/amd64", "ref": _child_ref(baseline_ref, "baseline-image", "amd64")},
        {"platform": "linux/arm64", "ref": _child_ref(baseline_ref, "baseline-image", "arm64")},
    ]
    assert json.loads(results["scan-candidate-refs"]) == [
        {"platform": "linux/amd64", "ref": _child_ref(candidate_ref, "candidate-image", "amd64")},
        {"platform": "linux/arm64", "ref": _child_ref(candidate_ref, "candidate-image", "arm64")},
    ]


def test_unlabeled_linux_descriptor_still_catches_differing_coverage(tmp_path):
    registry = {}
    baseline_ref = _register_index(registry, "baseline-image", [
        ("amd64", {"platform": _platform("amd64")}, _config("amd64")),
        ("arm64", None, _config("arm64")),
    ])
    candidate_ref = _register_image(registry, "candidate-image", ("amd64",))

    completed, _ = _run_resolver(
        tmp_path, _explicit_env(baseline_ref, candidate_ref), registry=registry)

    assert completed.returncode != 0
    assert "platform coverage differ" in completed.stderr


def test_non_image_index_entries_are_skipped(tmp_path):
    registry = {}
    attestation = {"platform": {"os": "unknown", "architecture": "unknown"},
                   "annotations": {"vnd.docker.reference.type": "attestation-manifest"}}
    entries = [
        ("amd64", {"platform": _platform("amd64")}, _config("amd64")),
        ("provenance", attestation, _config("unknown", "unknown")),
        ("windows", None, _config("amd64", "windows")),
    ]
    baseline_ref = _register_index(registry, "baseline-image", entries)
    candidate_ref = _register_index(registry, "candidate-image", entries)

    completed, results = _run_resolver(
        tmp_path, _explicit_env(baseline_ref, candidate_ref), registry=registry)

    assert completed.returncode == 0, completed.stderr
    assert [entry["platform"] for entry in json.loads(results["scan-baseline-refs"])] == [
        "linux/amd64"]
    assert [entry["platform"] for entry in json.loads(results["scan-candidate-refs"])] == [
        "linux/amd64"]


def test_unannotated_unknown_descriptor_fails_instead_of_guessing(tmp_path):
    registry = {}
    baseline_ref = _register_index(registry, "baseline-image", [
        ("amd64", {"platform": _platform("amd64")}, _config("amd64")),
        ("opaque", {"platform": {"os": "unknown", "architecture": "unknown"}},
         _config("unknown", "unknown")),
    ])
    candidate_ref = _register_image(registry, "candidate-image")

    completed, _ = _run_resolver(
        tmp_path, _explicit_env(baseline_ref, candidate_ref), registry=registry)

    assert completed.returncode != 0
    assert "Cannot determine the platform" in completed.stderr


def test_snapshot_pair_mode_rejects_platform_mismatch(tmp_path):
    registry = {}
    baseline_ref = _register_image(registry, "baseline-image", ("amd64",))
    candidate_ref = _register_image(registry, "candidate-image", ("arm64",))
    snapshots = [
        _snapshot("baseline-snap", "my-application", [("my-component", baseline_ref)]),
        _snapshot("candidate-snap", "my-application", [("my-component", candidate_ref)]),
    ]

    completed, _ = _run_resolver(tmp_path, _snapshot_mode_env(),
                                 snapshots=snapshots, registry=registry)

    assert completed.returncode != 0
    assert "platform coverage differ" in completed.stderr


@pytest.mark.parametrize("application", [None, "", {"application": "my-application"}])
def test_snapshot_pair_mode_rejects_missing_or_malformed_application(tmp_path, application):
    registry = {}
    snapshots, _, _ = _snapshot_pair(registry)
    snapshots[0]["spec"]["application"] = application

    completed, _ = _run_resolver(tmp_path, _snapshot_mode_env(),
                                 snapshots=snapshots, registry=registry)

    assert completed.returncode != 0
    assert "Snapshot has no application" in completed.stderr


def test_explicit_ref_mode_still_succeeds(tmp_path):
    registry = {}
    baseline_ref = _register_image(registry, "baseline-image")
    candidate_ref = _register_image(registry, "candidate-image")
    snapshots = [_snapshot("candidate-snap", "my-application",
                           [("my-component", candidate_ref)])]

    completed, results = _run_resolver(
        tmp_path,
        {"COMPONENT": "my-component", "BASELINE_REF": baseline_ref,
         "CANDIDATE_REF": candidate_ref, "SNAPSHOT": "candidate-snap"},
        snapshots=snapshots, registry=registry)

    assert completed.returncode == 0, completed.stderr
    assert results["baseline-image"] == baseline_ref
    assert results["candidate-image"] == candidate_ref
    assert results["prev-snapshot"] == ""
    assert results["baseline-release"] == ""


@pytest.mark.parametrize("qualify", [False, True])
def test_release_mode_automatic_lookup_still_succeeds(tmp_path, qualify):
    registry = {}
    snapshots, baseline_ref, candidate_ref = _release_snapshots(registry)
    env = _release_mode_env()
    if qualify:
        # A stage finalPipeline receives <namespace>/<name> for these inputs.
        env = {key: "ai-tenant/" + value for key, value in env.items()}
    env["PROD_RELEASE_PLAN"] = "custom-prod"

    completed, results = _run_resolver(
        tmp_path, env, snapshots=snapshots,
        release=_release("current-release", "base-images-stage", "candidate-snap"),
        releases_by_selector={_prod_selector("custom-prod"): [
            _release("previous-release", "custom-prod", "baseline-snap")]},
        registry=registry)

    assert completed.returncode == 0, completed.stderr
    assert results["component"] == "my-component"
    assert results["comparison-status"] == "compared"
    assert results["baseline-release"] == "previous-release"
    assert results["prev-snapshot"] == "baseline-snap"
    assert results["baseline-image"] == baseline_ref
    assert results["candidate-image"] == candidate_ref


def test_release_mode_defaults_to_the_derived_ga_prod_plan(tmp_path):
    registry = {}
    snapshots, baseline_ref, _ = _release_snapshots(registry)

    completed, results = _run_resolver(
        tmp_path, _release_mode_env(), snapshots=snapshots,
        release=_release("current-release", "base-images-stage", "candidate-snap"),
        releases_by_selector={_prod_selector("base-images-prod"): [
            _release("previous-release", "base-images-prod", "baseline-snap")]},
        registry=registry)

    assert completed.returncode == 0, completed.stderr
    assert results["baseline-release"] == "previous-release"
    assert results["baseline-image"] == baseline_ref
    # The log names the checked component and plan for audit evidence.
    assert "component=my-component prod-release-plan=base-images-prod" in completed.stdout


@pytest.mark.parametrize("stage_plan, prod_plan", [
    ("rhaiis-ubi9-stage", "rhaiis-ubi9-prod"),
    ("base-images-stage", "base-images-prod"),
    ("base-images-stage-release-trailing", "base-images-prod-release-trailing"),
    ("base-images-stage-3-5", "base-images-prod-3-5"),
])
def test_release_mode_derives_the_default_prod_plan(tmp_path, stage_plan, prod_plan):
    registry = {}
    snapshots, _, _ = _release_snapshots(registry)

    completed, results = _run_resolver(
        tmp_path, _release_mode_env(RELEASE_PLAN=stage_plan), snapshots=snapshots,
        release=_release("current-release", stage_plan, "candidate-snap"),
        releases_by_selector={_prod_selector(prod_plan): [
            _release("previous-release", prod_plan, "baseline-snap")]},
        registry=registry)

    assert completed.returncode == 0, completed.stderr
    assert results["baseline-release"] == "previous-release"


@pytest.mark.parametrize("allow_no_baseline", ["false", "true"])
def test_release_mode_requires_an_explicit_plan_for_non_stage(tmp_path, allow_no_baseline):
    completed, results = _run_resolver(
        tmp_path, _release_mode_env(RELEASE_PLAN="base-images-prod",
                                    ALLOW_NO_PROD_BASELINE=allow_no_baseline),
        release=_release("current-release", "base-images-prod", "candidate-snap"))

    assert completed.returncode != 0
    assert "Provide a prod-release-plan or tech-preview routing for a non-stage plan" in completed.stderr
    assert results == {}


@pytest.mark.parametrize("stage_plan, ga_plan", [
    ("base-images-stage", "base-images-prod"),
    ("base-images-stage-release-trailing", "base-images-prod-release-trailing"),
])
def test_release_mode_routes_a_listed_component_to_its_tech_preview_plan(tmp_path, stage_plan, ga_plan):
    registry = {}
    snapshots, baseline_ref, _ = _release_snapshots(registry)
    ga_release = _release("ga-release", ga_plan, "ga-snap")
    tech_preview_release = _release("tech-preview-release", "rhaiis-ubi9-tech-preview-prod",
                                    "baseline-snap")

    completed, results = _run_resolver(
        tmp_path,
        # PMT writes the generated component list as a block scalar, so the
        # value ends with a newline.
        _release_mode_env(RELEASE_PLAN=stage_plan,
                          TECH_PREVIEW_PROD_RELEASE_PLAN="rhaiis-ubi9-tech-preview-prod",
                          TECH_PREVIEW_COMPONENTS="my-component\n"),
        snapshots=snapshots, release=_release("current-release", stage_plan, "candidate-snap"),
        releases_by_selector={_prod_selector("rhaiis-ubi9-tech-preview-prod"): [tech_preview_release],
                              _prod_selector(ga_plan): [ga_release]},
        registry=registry)

    assert completed.returncode == 0, completed.stderr
    # The GA plan also has a successful Release; the exact route must not use it.
    assert results["baseline-release"] == "tech-preview-release"
    assert results["baseline-image"] == baseline_ref
    assert "prod-release-plan=rhaiis-ubi9-tech-preview-prod" in completed.stdout


def test_release_mode_keeps_the_derived_plan_for_components_not_listed_as_tech_preview(tmp_path):
    registry = {}
    snapshots, baseline_ref, _ = _release_snapshots(registry)

    completed, results = _run_resolver(
        tmp_path, _release_mode_env(TECH_PREVIEW_PROD_RELEASE_PLAN="tp-prod",
                                    TECH_PREVIEW_COMPONENTS="other-component\nanother-component"),
        snapshots=snapshots, release=_release("current-release", "base-images-stage", "candidate-snap"),
        releases_by_selector={_prod_selector("base-images-prod"): [
            _release("previous-release", "base-images-prod", "baseline-snap")]},
        registry=registry)

    assert completed.returncode == 0, completed.stderr
    assert results["baseline-release"] == "previous-release"
    assert results["baseline-image"] == baseline_ref


def test_release_mode_does_not_fall_back_to_the_ga_plan_for_a_tech_preview_route(tmp_path):
    registry = {}
    snapshots, _, _ = _release_snapshots(registry)

    completed, results = _run_resolver(
        tmp_path, _release_mode_env(TECH_PREVIEW_PROD_RELEASE_PLAN="rhaiis-ubi9-tech-preview-prod",
                                    TECH_PREVIEW_COMPONENTS="my-component"),
        snapshots=snapshots, release=_release("current-release", "base-images-stage", "candidate-snap"),
        releases_by_selector={_prod_selector("rhaiis-ubi9-tech-preview-prod"): [],
                              _prod_selector("base-images-prod"): [
                                  _release("ga-release", "base-images-prod", "baseline-snap")]},
        registry=registry)

    assert completed.returncode != 0
    assert ("No Released prod baseline for my-component in prod-release-plan "
            "rhaiis-ubi9-tech-preview-prod" in completed.stderr)
    assert results == {}


def test_release_mode_fails_a_first_release_by_default(tmp_path):
    registry = {}
    snapshots, _, _ = _release_snapshots(registry)

    completed, results = _run_resolver(
        tmp_path, _release_mode_env(), snapshots=snapshots,
        release=_release("current-release", "base-images-stage", "candidate-snap"),
        releases_by_selector={_prod_selector("base-images-prod"): []}, registry=registry)

    assert completed.returncode != 0
    assert ("No Released prod baseline for my-component in prod-release-plan base-images-prod"
            in completed.stderr)
    assert results == {}


def test_release_mode_reports_no_baseline_for_an_opted_in_first_release(tmp_path):
    registry = {}
    snapshots, _, candidate_ref = _release_snapshots(registry)

    completed, results = _run_resolver(
        tmp_path, _release_mode_env(ALLOW_NO_PROD_BASELINE="true"), snapshots=snapshots,
        release=_release("current-release", "base-images-stage", "candidate-snap"),
        releases_by_selector={_prod_selector("base-images-prod"): []}, registry=registry)

    assert completed.returncode == 0, completed.stderr
    # No fabricated zeros, resolved baseline or scan refs; the snapshot is untouched.
    assert results == {"component": "my-component", "comparison-status": "no-baseline",
                       "baseline-release": "", "prev-snapshot": "", "baseline-image": "",
                       "candidate-image": candidate_ref, "scan-baseline-refs": "",
                       "scan-candidate-refs": ""}
    assert "component=my-component prod-release-plan=base-images-prod" in completed.stdout
    assert "no-baseline" in completed.stdout


@pytest.mark.parametrize("env, message", [
    ({"TECH_PREVIEW_PROD_RELEASE_PLAN": "tp-prod"},
     "Set tech-preview-prod-release-plan and tech-preview-components together"),
    ({"TECH_PREVIEW_COMPONENTS": "my-component"},
     "Set tech-preview-prod-release-plan and tech-preview-components together"),
    ({"TECH_PREVIEW_PROD_RELEASE_PLAN": "tp/prod", "TECH_PREVIEW_COMPONENTS": "my-component"},
     "Invalid Kubernetes resource name: tech-preview-prod-release-plan"),
    ({"TECH_PREVIEW_PROD_RELEASE_PLAN": "TP-Prod", "TECH_PREVIEW_COMPONENTS": "my-component"},
     "Invalid Kubernetes resource name: tech-preview-prod-release-plan"),
    ({"TECH_PREVIEW_PROD_RELEASE_PLAN": "tp-prod", "TECH_PREVIEW_COMPONENTS": "My-Component"},
     "Invalid Kubernetes resource name: tech-preview-components entry"),
    ({"TECH_PREVIEW_PROD_RELEASE_PLAN": "tp-prod", "TECH_PREVIEW_COMPONENTS": "my component"},
     "Invalid Kubernetes resource name: tech-preview-components entry"),
    ({"TECH_PREVIEW_PROD_RELEASE_PLAN": "tp-prod",
      "TECH_PREVIEW_COMPONENTS": "my-component\nmy-component"},
     "Duplicate tech-preview component: my-component"),
])
def test_release_mode_rejects_malformed_or_half_set_tech_preview_inputs(tmp_path, env, message):
    completed, results = _run_resolver(tmp_path, _release_mode_env(**env))

    assert completed.returncode != 0
    assert message in completed.stderr
    assert results == {}


def test_release_mode_fails_when_the_prior_release_snapshot_is_unreadable(tmp_path):
    registry = {}
    snapshots, _, _ = _release_snapshots(registry)

    completed, results = _run_resolver(
        tmp_path, _release_mode_env(ALLOW_NO_PROD_BASELINE="true"), snapshots=snapshots,
        release=_release("current-release", "base-images-stage", "candidate-snap"),
        releases_by_selector={_prod_selector("base-images-prod"): [
            _release("previous-release", "base-images-prod", "missing-snapshot")]},
        registry=registry)

    assert completed.returncode != 0
    assert "missing-snapshot" in completed.stderr
    assert results == {}


def test_release_mode_fails_on_baseline_discovery_errors_when_no_baseline_is_allowed(tmp_path):
    registry = {}
    snapshots, _, _ = _release_snapshots(registry)

    completed, results = _run_resolver(
        tmp_path, _release_mode_env(ALLOW_NO_PROD_BASELINE="true"), snapshots=snapshots,
        release=_release("current-release", "base-images-stage", "candidate-snap"),
        releases_by_selector={_prod_selector("base-images-prod"): "release discovery failed"},
        registry=registry)

    assert completed.returncode != 0
    assert "release discovery failed" in completed.stderr
    assert results == {}


def test_release_mode_treats_a_never_released_prior_release_as_a_first_release(tmp_path):
    registry = {}
    snapshots, _, _ = _release_snapshots(registry)

    completed, results = _run_resolver(
        tmp_path, _release_mode_env(ALLOW_NO_PROD_BASELINE="true"), snapshots=snapshots,
        release=_release("current-release", "base-images-stage", "candidate-snap"),
        releases_by_selector={_prod_selector("base-images-prod"): [
            _release("failed-release", "base-images-prod", "baseline-snap", released=False)]},
        registry=registry)

    assert completed.returncode == 0, completed.stderr
    assert results["comparison-status"] == "no-baseline"
    assert results["baseline-release"] == ""


def test_release_mode_rejects_explicit_and_tech_preview_prod_plans_together(tmp_path):
    completed, results = _run_resolver(
        tmp_path, _release_mode_env(PROD_RELEASE_PLAN="prod-plan",
                                    TECH_PREVIEW_PROD_RELEASE_PLAN="tp-prod",
                                    TECH_PREVIEW_COMPONENTS="my-component"))

    assert completed.returncode != 0
    assert "Set prod-release-plan or the tech-preview inputs, not both" in completed.stderr
    assert results == {}


@pytest.mark.parametrize("value", ["", "True", "1", "yes", "true "])
def test_release_mode_rejects_allow_no_prod_baseline_values_other_than_true_or_false(
        tmp_path, value):
    completed, _ = _run_resolver(
        tmp_path, _release_mode_env(ALLOW_NO_PROD_BASELINE=value))

    assert completed.returncode != 0
    assert "allow-no-prod-baseline must be true or false" in completed.stderr


def test_release_mode_rejects_a_qualified_snapshot_that_differs_from_the_release(tmp_path):
    release = {
        "apiVersion": "appstudio.redhat.com/v1beta1",
        "kind": "Release",
        "metadata": {"name": "current-release", "namespace": "ai-tenant",
                     "labels": {COMPONENT_SELECTOR: "my-component"}},
        "spec": {"snapshot": "candidate-snap", "releasePlan": "stage-plan"},
    }

    completed, _ = _run_resolver(
        tmp_path,
        {"RELEASE": "ai-tenant/current-release", "RELEASE_PLAN": "ai-tenant/stage-plan",
         "SNAPSHOT": "ai-tenant/other-snap"},
        release=release)

    assert completed.returncode != 0
    assert "Release does not match snapshot/releasePlan" in completed.stderr


@pytest.mark.parametrize("env, message", [
    ({"RELEASE": "other-namespace/current-release"},
     "Expected a name in the current namespace: RELEASE"),
    ({"RELEASE_PLAN": "ai-tenant/"},
     "Invalid Kubernetes resource name: RELEASE_PLAN"),
    ({"SNAPSHOT": "ai-tenant/a/b"},
     "Expected a name in the current namespace: SNAPSHOT"),
    ({"SNAPSHOT": "/candidate-snap"},
     "Expected a name in the current namespace: SNAPSHOT"),
    ({"COMPONENT": "ai-tenant/my-component"},
     "Invalid Kubernetes resource name: COMPONENT"),
    ({"RELEASE": "ai-tenant/UPPER"},
     "Invalid Kubernetes resource name: RELEASE"),
])
def test_resolver_rejects_foreign_or_malformed_qualified_resource_names(tmp_path, env, message):
    completed, _ = _run_resolver(tmp_path, env)

    assert completed.returncode != 0
    assert message in completed.stderr


def test_pipeline_and_task_wire_baseline_snapshot_param():
    pipeline = yaml.safe_load(PIPELINE.read_text())
    pipeline_params = {param["name"]: param for param in pipeline["spec"]["params"]}
    assert pipeline_params["baseline-snapshot"]["default"] == ""
    resolve = next(task for task in pipeline["spec"]["tasks"] if task["name"] == "resolve")
    task_params = {param["name"]: param["value"] for param in resolve["params"]}
    assert task_params["baseline-snapshot"] == "$(params.baseline-snapshot)"

    task = yaml.safe_load(TASK.read_text())
    task_params = {param["name"]: param for param in task["spec"]["params"]}
    assert task_params["baseline-snapshot"]["default"] == ""
    env = {item["name"]: item for item in task["spec"]["steps"][0]["env"]}
    assert env["BASELINE_SNAPSHOT"]["value"] == "$(params.baseline-snapshot)"


def test_pipeline_and_task_wire_the_prod_plan_routing_inputs():
    pipeline = yaml.safe_load(PIPELINE.read_text())
    pipeline_params = {param["name"]: param for param in pipeline["spec"]["params"]}
    assert pipeline_params["tech-preview-prod-release-plan"]["default"] == ""
    assert pipeline_params["tech-preview-components"]["default"] == ""
    assert pipeline_params["allow-no-prod-baseline"]["default"] == "false"
    # The removed component=plan CSV feature must not come back as a duplicate.
    assert "prod-release-plan-overrides" not in pipeline_params
    pipeline_results = {result["name"]: result for result in pipeline["spec"]["results"]}
    assert pipeline_results["comparison-status"]["value"] == \
        "$(tasks.resolve.results.comparison-status)"
    resolve = next(task for task in pipeline["spec"]["tasks"] if task["name"] == "resolve")
    resolve_params = {param["name"]: param["value"] for param in resolve["params"]}
    assert resolve_params["tech-preview-prod-release-plan"] == \
        "$(params.tech-preview-prod-release-plan)"
    assert resolve_params["tech-preview-components"] == "$(params.tech-preview-components)"
    assert resolve_params["allow-no-prod-baseline"] == "$(params.allow-no-prod-baseline)"

    task = yaml.safe_load(TASK.read_text())
    task_params = {param["name"]: param for param in task["spec"]["params"]}
    assert task_params["tech-preview-prod-release-plan"]["default"] == ""
    assert task_params["tech-preview-components"]["default"] == ""
    assert task_params["allow-no-prod-baseline"]["default"] == "false"
    assert "prod-release-plan-overrides" not in task_params
    assert "comparison-status" in {result["name"] for result in task["spec"]["results"]}
    env = {item["name"]: item for item in task["spec"]["steps"][0]["env"]}
    assert env["TECH_PREVIEW_PROD_RELEASE_PLAN"]["value"] == \
        "$(params.tech-preview-prod-release-plan)"
    assert env["TECH_PREVIEW_COMPONENTS"]["value"] == "$(params.tech-preview-components)"
    assert env["ALLOW_NO_PROD_BASELINE"]["value"] == "$(params.allow-no-prod-baseline)"


def test_pipeline_skips_scan_and_annotation_without_a_baseline():
    pipeline = yaml.safe_load(PIPELINE.read_text())
    tasks = {task["name"]: task for task in pipeline["spec"]["tasks"]}
    compared = {"input": "$(tasks.resolve.results.comparison-status)",
                "operator": "in", "values": ["compared"]}

    assert tasks["scan"]["when"] == [compared]
    assert compared in tasks["annotate"]["when"]
    # The counts come from the skipped scan task, so they stay empty instead of
    # being synthesized as zeros when comparison-status is no-baseline.
    count_results = {result["name"]: result["value"] for result in pipeline["spec"]["results"]}
    for name in ("baseline-cve-count", "candidate-cve-count", "fixed-cve-count", "new-cve-count"):
        assert count_results[name] == f"$(tasks.scan.results.{name})"


@pytest.mark.parametrize("revision", ["main", CODE_REVISION])
def test_resolver_accepts_main_or_a_full_lower_case_sha_task_revision(tmp_path, revision):
    registry = {}
    snapshots, baseline_ref, candidate_ref = _snapshot_pair(registry)

    completed, results = _run_resolver(
        tmp_path, _snapshot_mode_env() | {"CODE_REVISION": revision},
        snapshots=snapshots, registry=registry)

    assert completed.returncode == 0, completed.stderr
    assert results["candidate-image"] == candidate_ref


@pytest.mark.parametrize("revision", ["", "MAIN", "Main", "16ce543", "main\n",
                                     CODE_REVISION.upper(), "release-3.5", "main@HEAD"])
def test_resolver_rejects_task_revisions_other_than_main_or_a_full_lower_case_sha(
        tmp_path, revision):
    completed, _ = _run_resolver(tmp_path, _snapshot_mode_env() | {"CODE_REVISION": revision})

    assert completed.returncode != 0
    assert ("task-revision must be main or a full lower-case 40-character Git commit SHA"
            in completed.stderr)
