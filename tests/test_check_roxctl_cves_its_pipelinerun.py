from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parent.parent
PIPELINERUN = (
    ROOT / "pipelineruns" / "check-roxctl-cves-its-base-image-cpu-torch2-15.yaml"
)
ACS_SCAN_DIFF_TASK = ROOT / "tasks" / "acs-scan-diff.yaml"


def _pipelinerun_spec():
    return yaml.safe_load(PIPELINERUN.read_text())["spec"]


def _task(spec):
    tasks = spec["pipelineSpec"]["tasks"]
    assert [task["name"] for task in tasks] == ["check-roxctl-cves"]
    return tasks[0]


def test_wrapper_runs_the_canonical_task_in_a_narrow_inline_pipeline():
    spec = _pipelinerun_spec()
    task = _task(spec)
    resolver = {param["name"]: param["value"] for param in task["taskRef"]["params"]}

    # No pipelineRef: the definition is the inline pipelineSpec, so nothing it fixes can be
    # overridden by a pipelineRef target or by a PipelineRun param.
    assert "pipelineRef" not in spec
    assert task["taskRef"]["resolver"] == "git"
    assert resolver["url"] == "https://github.com/red-hat-data-services/aipcc-konflux-data"
    assert resolver["revision"] == "main"
    assert resolver["pathInRepo"] == "tasks/check-roxctl-cves.yaml"
    # One Task, the same 1h budget, and the legacy result contract the ITS reads.
    assert task["timeout"] == "1h"
    results = [result["name"] for result in spec["pipelineSpec"]["results"]]
    assert results == ["TEST_OUTPUT", "CVE_COUNT", "CVE_SUMMARY", "SCANNED_IMAGE"]
    assert "timeouts" not in spec


def test_wrapper_fixes_the_acs_image_and_component_at_the_task_layer():
    spec = _pipelinerun_spec()
    task = _task(spec)
    task_params = {param["name"]: param["value"] for param in task["params"]}

    assert task_params["fallback-component"] == "base-image-cpu-torch2-15"
    # The same digest-pinned ACS client as tasks/acs-scan-diff.yaml, so one bump keeps the
    # advisory scan and the release-evidence scan on the same roxctl build.
    acs_scan_diff = yaml.safe_load(ACS_SCAN_DIFF_TASK.read_text())["spec"]["stepTemplate"][
        "image"
    ]
    assert task_params["scanner-image"] == acs_scan_diff
    # Neither value is reachable from a param, so no PipelineRun param or scenario param can
    # select an image that runs under the build account or another component.
    assert [param["name"] for param in spec["pipelineSpec"]["params"]] == [
        "SNAPSHOT",
        "enforce",
    ]
    assert "params" not in spec
    assert task_params["SNAPSHOT"] == "$(params.SNAPSHOT)"
    assert task_params["enforce"] == "$(params.enforce)"


def test_wrapper_runs_the_task_as_the_build_account_under_the_shared_runner():
    spec = _pipelinerun_spec()

    assert spec["taskRunTemplate"] == {"serviceAccountName": "konflux-integration-runner"}
    assert spec["taskRunSpecs"] == [
        {
            "pipelineTaskName": "check-roxctl-cves",
            "serviceAccountName": "build-pipeline-base-image-cpu-torch2-15",
            "podTemplate": {"imagePullSecrets": [{"name": "global-pull-secret"}]},
        }
    ]
