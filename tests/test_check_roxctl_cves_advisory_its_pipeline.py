import re
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parent.parent
ADVISORY_PIPELINE = ROOT / "pipelines" / "check-roxctl-cves-advisory-its.yaml"
CANONICAL_PIPELINE = ROOT / "pipelines" / "check-roxctl-cves-its.yaml"
TASK = ROOT / "tasks" / "check-roxctl-cves.yaml"
TRUSTED_REPO_URL = "https://github.com/red-hat-data-services/aipcc-konflux-data"
ROXCTL_IMAGE = re.compile(
    r"registry\.redhat\.io/advanced-cluster-security/rhacs-roxctl-rhel9:4\.11\.5"
    r"@sha256:[0-9a-f]{64}"
)
RELEASE_SERVICE_UTILS = re.compile(
    r"quay\.io/konflux-ci/release-service-utils@sha256:[0-9a-f]{64}"
)
RESULT_NAMES = ["TEST_OUTPUT", "CVE_COUNT", "CVE_SUMMARY", "SCANNED_IMAGE"]


def _spec(path):
    return yaml.safe_load(path.read_text())["spec"]


def _body(path):
    """The resource itself, without the header comment that explains it."""
    return path.read_text().split("---")[-1]


def _task_params(spec):
    assert [task["name"] for task in spec["tasks"]] == ["check-roxctl-cves"]
    return {param["name"]: param["value"] for param in spec["tasks"][0]["params"]}


def test_advisory_pipeline_runs_the_canonical_task_from_the_trusted_repository():
    spec = _spec(ADVISORY_PIPELINE)
    task = spec["tasks"][0]
    resolver = {param["name"]: param["value"] for param in task["taskRef"]["params"]}

    # The Task is not copied: both pipelines resolve the same file from the trusted repo,
    # so a pull-request Snapshot cannot supply the advisory scan's literals.
    assert _body(ADVISORY_PIPELINE).startswith("\nkind: Pipeline")
    assert task["taskRef"]["resolver"] == "git"
    assert resolver == {
        "url": TRUSTED_REPO_URL,
        "revision": "main",
        "pathInRepo": "tasks/check-roxctl-cves.yaml",
    }
    assert spec["tasks"][0]["taskRef"] == _spec(CANONICAL_PIPELINE)["tasks"][0]["taskRef"]


def test_advisory_pipeline_keeps_the_result_contract():
    spec = _spec(ADVISORY_PIPELINE)

    assert [result["name"] for result in spec["results"]] == RESULT_NAMES
    assert spec["results"] == _spec(CANONICAL_PIPELINE)["results"]


def test_advisory_pipeline_fixes_the_opt_in_and_the_scanner_image():
    spec = _spec(ADVISORY_PIPELINE)
    task_params = _task_params(spec)
    task_scan_image_default = next(
        param["default"]
        for param in _spec(TASK)["params"]
        if param["name"] == "scanner-image"
    )

    # A literal opt-in and a literal, digest-pinned ACS client: neither is reachable from a
    # PipelineRun param or a scenario param, so no caller can turn the scan on for another
    # image or point it at another client.
    assert task_params["enable-acs-fallback"] == "true"
    assert ROXCTL_IMAGE.fullmatch(task_params["scanner-image"])
    assert task_params["scanner-image"] != task_scan_image_default
    assert RELEASE_SERVICE_UTILS.fullmatch(task_scan_image_default)
    # Everything else comes from the controller or the ITS, unchanged.
    assert task_params["SNAPSHOT"] == "$(params.SNAPSHOT)"
    assert task_params["enforce"] == "$(params.enforce)"


def test_advisory_pipeline_exposes_only_controller_and_scenario_params():
    spec = _spec(ADVISORY_PIPELINE)
    params = {param["name"]: param for param in spec["params"]}

    # SNAPSHOT comes from the controller and enforce from the ITS; the image params are
    # declared, defaulted and unused because the controller adds them for a PipelineRun
    # that runs as the component account. Nothing selects an image, component or account.
    assert list(params) == ["SNAPSHOT", "enforce", "image-url", "image-digest"]
    assert "default" not in params["SNAPSHOT"]
    assert params["enforce"]["default"] == "false"
    assert params["image-url"]["default"] == ""
    assert params["image-digest"]["default"] == ""
    assert "scanner-image" not in params
    assert "enable-acs-fallback" not in params
    assert "$(params.image-url)" not in _body(ADVISORY_PIPELINE)
    assert "$(params.image-digest)" not in _body(ADVISORY_PIPELINE)


def test_advisory_pipeline_leaves_the_service_account_to_the_controller():
    spec = _spec(ADVISORY_PIPELINE)

    # The controller runs a component Snapshot's PipelineRun as its-pipeline-<component>
    # when the scenario opts in, and the Task checks that identity from its own pod. Naming
    # an account here would silently disable that opt-in and hide the controller fallback.
    assert "taskRunTemplate" not in spec
    assert "taskRunSpecs" not in spec
    assert "serviceAccountName" not in _body(ADVISORY_PIPELINE)


def test_advisory_pipeline_gives_the_scan_a_budget_above_the_network_window():
    spec = _spec(ADVISORY_PIPELINE)

    # The advisory scan adds up to one 30m client request per manifest, so this pipeline
    # keeps the 1h task timeout over the task's 45m network window, and leaves the
    # PipelineRun's own timeouts to the controller.
    assert spec["tasks"][0]["timeout"] == "1h"
    assert "timeouts" not in spec
    assert _spec(CANONICAL_PIPELINE)["tasks"][0]["timeout"] == "15m"


def test_advisory_pipeline_header_documents_the_pmt_entry():
    header = ADVISORY_PIPELINE.read_text().split("---")[0]

    # The operator-facing part of this file: the PMT scenario entry that reaches this
    # pipeline, including the component ServiceAccount opt-in the task's identity check
    # depends on, and the regular pipeline resolver path PMT renders.
    for expected in (
        "template: its-konflux-data",
        "name: check-roxctl-cves",
        "path_in_repo: pipelines/check-roxctl-cves-advisory-its.yaml",
        "optional: true",
        "component_service_account: true",
        "components:",
        "resourceKind: pipeline",
        "value: pipelines/check-roxctl-cves-advisory-its.yaml",
    ):
        assert expected in header
