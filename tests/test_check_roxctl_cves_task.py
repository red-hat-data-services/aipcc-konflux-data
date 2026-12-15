import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parent.parent
TASK = ROOT / "tasks" / "check-roxctl-cves.yaml"
PIPELINE = ROOT / "pipelines" / "check-roxctl-cves-its.yaml"
ADVISORY_PIPELINE = ROOT / "pipelines" / "check-roxctl-cves-advisory-its.yaml"
CLAIR_TASK = ROOT / "tasks" / "check-clair-cves.yaml"
CLAIR_PIPELINE = ROOT / "pipelines" / "check-clair-cves-its.yaml"
RELEASE_SERVICE_UTILS = re.compile(
    r"quay\.io/konflux-ci/release-service-utils@sha256:[0-9a-f]{64}"
)
IMAGE_DIGEST = "sha256:" + "a" * 64
RESULT_NAMES = ["TEST_OUTPUT", "CVE_COUNT", "CVE_SUMMARY", "SCANNED_IMAGE"]


def _task():
    return yaml.safe_load(TASK.read_text())


def _step(name):
    return next(step for step in _task()["spec"]["steps"] if step["name"] == name)


def _jq_reports_program():
    match = re.search(r"JQ_REPORTS='\n(.*?)\n'", _step("fetch-reports")["script"], re.S)
    assert match, "the fetch-reports script no longer defines JQ_REPORTS as a block"
    return match.group(1)


def _jq_expected_digests_program():
    match = re.search(
        r"JQ_EXPECTED_DIGESTS='\n(.*?)\n'", _step("fetch-reports")["script"], re.S
    )
    assert match, "the fetch-reports script no longer defines JQ_EXPECTED_DIGESTS as a block"
    return match.group(1)


def _digest(char):
    return "sha256:" + char * 64


def _attestation_line(subject_digest, reports):
    payload = {
        "_type": "https://in-toto.io/Statement/v0.1",
        # in-toto records the digest as bare hex, without the sha256: prefix.
        "subject": [{"name": "image", "digest": {"sha256": subject_digest.split(":", 1)[-1]}}],
        "predicate": {
            "buildConfig": {
                "tasks": [
                    {
                        "name": "roxctl-scan",
                        "results": [{"name": "REPORTS", "value": reports}],
                    }
                ]
            }
        },
    }
    return json.dumps({"payload": base64.b64encode(json.dumps(payload).encode()).decode()})


# A Clair-only build inventory as the shared build pipeline attests it: the tasks the
# PipelineRun ran, with clair-scan and no roxctl-scan.
CLAIR_ONLY_TASKS = [
    {"name": "prefetch-dependencies-oci-ta", "status": "Succeeded", "results": []},
    {
        "name": "clair-scan",
        "status": "Succeeded",
        "results": [{"name": "SCAN_OUTPUT", "value": "{}"}],
    },
]


def _build_attestation(
    subject_digest,
    tasks=CLAIR_ONLY_TASKS,
    build_config=True,
    predicate_type="https://slsa.dev/provenance/v0.2",
    statement_type="https://in-toto.io/Statement/v0.1",
):
    """A Konflux build attestation: an in-toto statement with an SLSA provenance predicate."""
    predicate = {"buildType": "https://konflux-ci.dev/typed/v0"}
    if build_config:
        predicate["buildConfig"] = {} if tasks is None else {"tasks": tasks}
    payload = {
        "_type": statement_type,
        "predicateType": predicate_type,
        "subject": [{"name": "image", "digest": {"sha256": subject_digest.split(":", 1)[-1]}}],
        "predicate": predicate,
    }
    return json.dumps({"payload": base64.b64encode(json.dumps(payload).encode()).decode()})


def _sbom_attestation(subject_digest, **extra_predicate_fields):
    """A digest-matched attestation that is not build provenance."""
    payload = {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://cyclonedx.org/bom",
        "subject": [{"name": "image", "digest": {"sha256": subject_digest.split(":", 1)[-1]}}],
        "predicate": {"bomFormat": "CycloneDX", **extra_predicate_fields},
    }
    return json.dumps({"payload": base64.b64encode(json.dumps(payload).encode()).decode()})


def _run_report_step(
    tmp_path,
    reports,
    patched="Critical,High",
    unpatched="",
    enforce="false",
    error=None,
    fallback=False,
    acs=None,
    expected=None,
):
    """Run the report-cves script against report blobs or advisory ACS scans."""
    script = _step("report-cves")["script"]
    workspace = tmp_path / "workspace"
    (workspace / "reports").mkdir(parents=True)
    for name, content in reports.items():
        (workspace / "reports" / name).write_text(content)
    (workspace / "image-ref").write_text("quay.io/example/image@" + IMAGE_DIGEST)
    if error is not None:
        (workspace / "error").write_text(error)
    if fallback:
        # What fetch-reports leaves behind when the build published no roxctl report.
        (workspace / "fallback-needed").write_text("")
        (workspace / "expected-digests").write_text(
            "".join(digest + "\n" for digest in (expected or []))
        )
        (workspace / "acs").mkdir()
        for digest, content in (acs or {}).items():
            (workspace / "acs" / (digest.split(":", 1)[-1] + ".json")).write_text(content)
    # The task hardcodes its workspace; point it at the fixture directory.
    script = script.replace("/workspace", str(workspace))

    result_paths = {}
    for result in RESULT_NAMES:
        path = tmp_path / f"{result}.txt"
        path.write_text("")
        result_paths[result] = path
        script = script.replace(f"$(results.{result}.path)", str(path))

    script_path = tmp_path / "report-cves.py"
    script_path.write_text(script)
    env = {
        "PATH": os.environ["PATH"],
        "PATCHED_SEVERITIES": patched,
        "UNPATCHED_SEVERITIES": unpatched,
        "CVE_LEEWAY": "Critical=6,High=29",
        "ENFORCE": enforce,
    }
    proc = subprocess.run(
        [sys.executable, str(script_path)],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return {
        "test_output": json.loads(result_paths["TEST_OUTPUT"].read_text()),
        "cve_count": result_paths["CVE_COUNT"].read_text(),
        "cve_summary": result_paths["CVE_SUMMARY"].read_text(),
        "scanned_image": result_paths["SCANNED_IMAGE"].read_text(),
        "log": proc.stdout,
    }


def _report(*entries):
    return json.dumps({"roxctl_new": list(entries)})


def test_check_roxctl_task_keeps_the_clair_its_interface():
    clair = yaml.safe_load(CLAIR_TASK.read_text())["spec"]
    roxctl = _task()["spec"]

    # The advisory ACS scan is roxctl-only, so its two params are the ones the Clair ITS does
    # not share. Their defaults keep the shared settings interface unchanged.
    roxctl_only = {"enable-acs-fallback", "scanner-image"}
    fallback = next(p for p in roxctl["params"] if p["name"] == "enable-acs-fallback")
    assert fallback["default"] == "false"
    shared = [p for p in roxctl["params"] if p["name"] not in roxctl_only]

    assert [p["name"] for p in shared] == [p["name"] for p in clair["params"]]
    assert [p.get("default") for p in shared] == [
        p.get("default") for p in clair["params"]
    ]
    assert [r["name"] for r in roxctl["results"]] == [r["name"] for r in clair["results"]]


def test_check_roxctl_its_pipeline_keeps_the_clair_its_interface():
    clair = yaml.safe_load(CLAIR_PIPELINE.read_text())["spec"]
    roxctl = yaml.safe_load(PIPELINE.read_text())["spec"]

    # The canonical pipeline is report-only: it exposes neither ACS param to a caller, so
    # its param list is the Clair ITS's again.
    assert [p["name"] for p in roxctl["params"]] == [p["name"] for p in clair["params"]]
    assert [p.get("default") for p in roxctl["params"]] == [
        p.get("default") for p in clair["params"]
    ]
    assert [r["name"] for r in roxctl["results"]] == [r["name"] for r in clair["results"]]
    assert roxctl["tasks"][0]["taskRef"]["params"][-1] == {
        "name": "pathInRepo",
        "value": "tasks/check-roxctl-cves.yaml",
    }


def test_the_report_only_pipeline_does_not_expose_the_acs_fallback():
    pipeline = yaml.safe_load(PIPELINE.read_text())["spec"]
    names = [param["name"] for param in pipeline["params"]]
    task_params = {param["name"]: param["value"] for param in pipeline["tasks"][0]["params"]}
    fetch_env = {
        entry["name"]: entry.get("value") for entry in _step("fetch-reports")["env"]
    }
    pod_account = next(
        entry for entry in _step("fetch-reports")["env"]
        if entry["name"] == "POD_SERVICE_ACCOUNT_NAME"
    )
    task_param_defaults = {param["name"]: param.get("default") for param in _task()["spec"]["params"]}

    # No caller of the canonical pipeline can enable the scan or pick an ACS image.
    assert "enable-acs-fallback" not in names
    assert "scanner-image" not in names
    assert "enable-acs-fallback" not in task_params
    assert "scanner-image" not in task_params
    # The Task still takes both, defaulting to report-only, and binds the opt-in through
    # the environment rather than interpolating it into a script body.
    assert task_param_defaults["enable-acs-fallback"] == "false"
    assert fetch_env["ENABLE_ACS_FALLBACK"] == "$(params.enable-acs-fallback)"
    assert "$(params.enable-acs-fallback)" not in _step("fetch-reports")["script"]
    # The account the scan acts as is read from the pod, never taken from a param.
    assert pod_account == {
        "name": "POD_SERVICE_ACCOUNT_NAME",
        "valueFrom": {"fieldRef": {"fieldPath": "spec.serviceAccountName"}},
    }


def test_the_network_work_window_fits_inside_each_pipeline_timeout():
    steps = {step["name"]: step for step in _task()["spec"]["steps"]}
    fetch_env = {
        entry["name"]: entry.get("value") for entry in steps["fetch-reports"]["env"]
    }
    script = steps["fetch-reports"]["script"]
    window = int(fetch_env["NETWORK_BUDGET_SECONDS"])
    # 45m of network work, plus the 5s TERM-to-KILL grace reserved per call, stays strictly
    # inside the advisory pipeline's 1h PipelineTask timeout.
    assert window == 2700
    assert window + 5 < 3600
    # Report-only, the same task runs under the canonical pipeline's 15m timeout, so the
    # window shrinks to 12m to leave the report step time to emit its results.
    assert 'if [ "${ENABLE_ACS_FALLBACK}" != "true" ] && [ "${budget}" -gt 720 ]' in script
    assert "budget=720" in script
    assert 720 + 5 < 900
    # The ACS step has no budget of its own: it reads the deadline the fetch step records.
    assert "NETWORK_BUDGET_SECONDS" not in {
        entry["name"] for entry in steps["acs-fallback-scan"]["env"]
    }
    canonical = yaml.safe_load(PIPELINE.read_text())["spec"]
    advisory = yaml.safe_load(ADVISORY_PIPELINE.read_text())["spec"]
    assert canonical["tasks"][0]["timeout"] == "15m"
    assert advisory["tasks"][0]["timeout"] == "1h"


def test_the_steps_use_their_digest_pinned_images():
    steps = {step["name"]: step["image"] for step in _task()["spec"]["steps"]}
    for name in ("fetch-reports", "report-cves"):
        assert RELEASE_SERVICE_UTILS.fullmatch(steps[name]), steps[name]
    # The scan step runs whatever scanner-image names, so a run that never scans does not
    # pull a second image.
    assert steps["acs-fallback-scan"] == "$(params.scanner-image)"


def test_the_scanner_image_default_is_the_image_the_run_already_pulls():
    params = {param["name"]: param for param in _task()["spec"]["params"]}
    steps = {step["name"]: step["image"] for step in _task()["spec"]["steps"]}

    # Legacy effective image: a caller that never scans pulls nothing it does not pull for
    # the data steps already, so the no-op scan step adds no registry dependency.
    assert params["scanner-image"]["default"] == steps["fetch-reports"]
    assert params["scanner-image"]["default"] == steps["report-cves"]
    assert RELEASE_SERVICE_UTILS.fullmatch(params["scanner-image"]["default"])


@pytest.mark.skipif(shutil.which("jq") is None, reason="jq is not installed")
def test_expected_scan_digests_follow_get_image_manifests(tmp_path):
    # index: get_image_manifests lowercases the architecture and the last manifest of an
    # architecture wins, so this is the exact set roxctl-scan keys REPORTS by.
    index = tmp_path / "raw-manifest.json"
    index.write_text(
        json.dumps(
            {
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [
                    {"digest": _digest("a"), "platform": {"architecture": "amd64"}},
                    {"digest": _digest("b"), "platform": {"architecture": "arm64"}},
                    {"digest": _digest("c"), "platform": {"architecture": "AMD64"}},
                ],
            }
        )
    )

    def expected(path):
        proc = subprocess.run(
            ["jq", "-r", "--arg", "subject", IMAGE_DIGEST, _jq_expected_digests_program(), path],
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0, proc.stderr
        return sorted(proc.stdout.split())

    assert expected(str(index)) == [_digest("b"), _digest("c")]

    # single manifest: get_image_manifests returns the image digest itself.
    single = tmp_path / "single.json"
    single.write_text(json.dumps({"mediaType": "application/vnd.oci.image.manifest.v1+json"}))
    assert expected(str(single)) == [IMAGE_DIGEST]


@pytest.mark.skipif(shutil.which("jq") is None, reason="jq is not installed")
def test_report_map_pairs_come_only_from_the_statement_about_this_image(tmp_path):
    attestation = tmp_path / "attestation.jsonl"
    attestation.write_text(
        "\n".join(
            [
                _attestation_line(
                    IMAGE_DIGEST,
                    json.dumps({_digest("b"): _digest("c"), _digest("d"): _digest("e")}),
                ),
                # A statement about a different image must not contribute evidence.
                _attestation_line(_digest("f"), json.dumps({_digest("f"): _digest("1")})),
                # A malformed REPORTS value must not abort jq part-way.
                _attestation_line(IMAGE_DIGEST, "not-json"),
                # A report map in the Clair shape is not a roxctl REPORTS map.
                _attestation_line(IMAGE_DIGEST, json.dumps([_digest("2")])),
            ]
        )
        + "\n"
    )

    proc = subprocess.run(
        [
            "jq",
            "-r",
            "--arg",
            "subject",
            IMAGE_DIGEST.split(":", 1)[1],
            _jq_reports_program(),
            str(attestation),
        ],
        capture_output=True,
        text=True,
    )

    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.splitlines() == [
        "%s %s" % (_digest("b"), _digest("c")),
        "%s %s" % (_digest("d"), _digest("e")),
    ]


def test_report_cves_buckets_findings_the_way_conforma_does(tmp_path):
    result = _run_report_step(
        tmp_path,
        {
            "report-1-1.json": _report(
                {
                    "cve": "CVE-2025-0001",
                    "severity": "CRITICAL_VULNERABILITY_SEVERITY",
                    "fixedBy": "0:1.2.3-1.el9",
                    "advisory": [{"name": "RHSA-2025:0001", "link": "https://example/1"}],
                    "components": [
                        {"component": "openssl", "version": "1.2.2-1.el9", "source": "var/lib/rpm"}
                    ],
                },
                {
                    "cve": "CVE-2025-0002",
                    "severity": "IMPORTANT_VULNERABILITY_SEVERITY",
                    "fixedBy": "",
                    "components": [
                        {"component": "glibc", "version": "2.34", "source": "var/lib/rpm"}
                    ],
                },
                {
                    "cve": "CVE-2025-0003",
                    "severity": "MODERATE_VULNERABILITY_SEVERITY",
                    "fixedBy": "0:4.0-1",
                    "components": [{"component": "zlib", "version": "4.0"}],
                },
            ),
            # The same CVE repeats in the report of the other architecture.
            "report-2-1.json": _report(
                {
                    "cve": "CVE-2025-0001",
                    "severity": "CRITICAL_VULNERABILITY_SEVERITY",
                    "fixedBy": "0:1.2.3-1.el9",
                    "components": [
                        {"component": "openssl", "version": "1.2.2-1.el9", "source": "var/lib/rpm"}
                    ],
                }
            ),
        },
    )

    # Only the patched Critical CVE is at the stock thresholds.
    assert result["test_output"]["result"] == "WARNING"
    assert result["cve_count"] == "1"
    assert result["cve_summary"] == "Critical=1 patched=1 unpatched=0 blocking=1 pending=0"
    assert "CVE-2025-0001" in result["log"]
    assert "CVE-2025-0002" not in result["log"]
    assert "RHSA-2025:0001" in result["log"]
    assert result["scanned_image"] == "quay.io/example/image@" + IMAGE_DIGEST


def test_report_cves_enforces_unpatched_findings_when_configured(tmp_path):
    report = {
        "report-1-1.json": _report(
            {
                "cve": "CVE-2025-0002",
                "severity": "IMPORTANT_VULNERABILITY_SEVERITY",
                "fixedBy": "",
                "components": [{"component": "glibc", "version": "2.34"}],
            },
            {
                "cve": "CVE-2025-0004",
                "severity": "UNKNOWN_VULNERABILITY_SEVERITY",
                "fixedBy": "",
            },
        )
    }

    result = _run_report_step(
        tmp_path, report, patched="", unpatched="High,Unknown", enforce="true"
    )

    assert result["test_output"]["result"] == "FAILURE"
    assert result["test_output"]["failures"] == 2
    assert result["cve_count"] == "2"
    assert result["cve_summary"] == "High=1 Unknown=1 patched=0 unpatched=2 blocking=2 pending=0"


@pytest.mark.parametrize(
    ("first_severity", "first_fix"),
    [("IMPORTANT_VULNERABILITY_SEVERITY", ""), ("MODERATE_VULNERABILITY_SEVERITY", "2.35")],
)
def test_report_cves_keeps_matching_findings_from_later_architectures(
    tmp_path, first_severity, first_fix
):
    finding = {
        "cve": "CVE-2025-0002",
        "severity": "IMPORTANT_VULNERABILITY_SEVERITY",
        "fixedBy": "2.35",
        "components": [{"component": "glibc", "version": "2.34"}],
    }
    result = _run_report_step(
        tmp_path,
        {
            "report-1-1.json": _report(dict(finding, severity=first_severity, fixedBy=first_fix)),
            "report-2-1.json": _report(finding),
            "report-3-1.json": _report(finding),
        },
        enforce="true",
    )

    assert result["test_output"]["result"] == "FAILURE"
    assert result["test_output"]["failures"] == 1
    assert result["cve_count"] == "1"


def test_a_report_without_roxctl_new_is_an_error_not_a_clean_image(tmp_path):
    result = _run_report_step(
        tmp_path,
        {
            # Clair-shaped and arbitrary payloads are not roxctl reports.
            "report-1-1.json": json.dumps({"vulnerabilities": {}}),
            "report-2-1.json": json.dumps({"unexpected": []}),
        },
    )

    assert result["test_output"]["result"] == "ERROR"
    assert "roxctl_new" in result["test_output"]["note"]
    assert result["cve_count"] == "0"


def test_error_from_an_earlier_step_is_reported_as_error(tmp_path):
    result = _run_report_step(
        tmp_path, {}, error="no roxctl-scan REPORTS entry found in the attestation"
    )

    assert result["test_output"]["result"] == "ERROR"
    assert result["test_output"]["note"] == "no roxctl-scan REPORTS entry found in the attestation"


ROX_REPORT_MEDIA_TYPE = "application/vnd.redhat.rox-report+json"
STUB = '''#!/usr/bin/env python3
"""Stand-in for skopeo and cosign: serves a fixture registry from JSON."""
import json
import os
import signal
import sys
import time

name = os.path.basename(sys.argv[0])
args = sys.argv[1:]
with open(os.environ["STUB_CALL_LOG"], "a") as log:
    print(name, *args, file=log)
registry = json.load(open(os.environ["STUB_REGISTRY"]))

if name == "cosign":
    sys.stdout.write(registry["attestation"])
elif args[0] == "inspect":
    if registry.get("hang"):
        # A client that ignores SIGTERM, so only kill escalation can end it.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        time.sleep(300)
    print(json.dumps(registry["manifests"][args[-1].rsplit("@", 1)[1]]))
elif args[0] == "copy":
    digest = args[-2].rsplit("@", 1)[1]
    with open(os.environ["STUB_COPY_LOG"], "a") as log:
        log.write(args[-2] + " -> " + args[-1] + "\\n")
    layout = args[-1][len("oci:"):].rsplit(":", 1)[0]
    blobs = os.path.join(layout, "blobs", "sha256")
    os.makedirs(blobs, exist_ok=True)
    manifest = registry["manifests"][digest]
    with open(os.path.join(blobs, digest.split(":", 1)[1]), "w") as fh:
        fh.write(json.dumps(manifest))
    for layer in manifest.get("layers", []):
        with open(os.path.join(blobs, layer["digest"].split(":", 1)[1]), "w") as fh:
            fh.write(registry["blobs"][layer["digest"]])
    with open(os.path.join(layout, "index.json"), "w") as fh:
        json.dump({"schemaVersion": 2, "manifests": [{"digest": digest}]}, fh)
else:
    sys.exit("unsupported call: %s %s" % (name, args))
'''


def _report_artifact(subject, report):
    """An OCI artifact manifest as oras attach writes it, plus its report blob."""
    layer = "sha256:" + hashlib.sha256(report.encode()).hexdigest()
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "artifactType": ROX_REPORT_MEDIA_TYPE,
        "config": {"mediaType": "application/vnd.oci.empty.v1+json", "digest": _digest("0")},
        "layers": [{"mediaType": ROX_REPORT_MEDIA_TYPE, "digest": layer}],
    }
    if subject:
        manifest["subject"] = {"mediaType": "application/vnd.oci.image.manifest.v1+json",
                               "digest": subject}
    return manifest, {layer: report}


def _index(*manifests):
    return {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": list(manifests),
    }


def _platform(digest, architecture):
    return {
        "digest": digest,
        "platform": {"architecture": architecture, "os": "linux"},
    }


def _run_fetch_step(
    tmp_path,
    raw_manifest,
    attestation,
    reports,
    without_timeout=False,
    budget=None,
    hang=False,
    unreadable_clock=False,
    now=None,
    component="image",
    enable_acs_fallback="false",
    pod_service_account=None,
):
    """Run the fetch-reports script with skopeo and cosign replaced by fixture stubs."""
    manifests = {IMAGE_DIGEST: raw_manifest}
    blobs = {}
    for digest, (manifest, report_blobs) in reports.items():
        manifests[digest] = manifest
        blobs.update(report_blobs)

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    auth = tmp_path / "auth"
    auth.mkdir()
    (auth / "config.json").write_text('{"auths": {}}')
    registry = tmp_path / "registry.json"
    registry.write_text(
        json.dumps(
            {"manifests": manifests, "blobs": blobs, "attestation": attestation, "hang": hang}
        )
    )
    copy_log = tmp_path / "copies.log"
    copy_log.write_text("")
    call_log = tmp_path / "stub-calls.log"
    call_log.write_text("")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for tool in ("skopeo", "cosign"):
        stub = bin_dir / tool
        stub.write_text(STUB)
        stub.chmod(0o755)

    # The task hardcodes /workspace and /auth; point them at the fixtures.
    script = _step("fetch-reports")["script"]
    script = script.replace("/workspace", str(workspace)).replace("/auth", str(auth))
    if unreadable_clock:
        script = script.replace("/proc/uptime", str(tmp_path / "missing-uptime"))
    script_path = tmp_path / "fetch-reports.sh"

    env = {
        "PATH": str(bin_dir) + ":" + os.environ["PATH"],
        "STUB_REGISTRY": str(registry),
        "STUB_COPY_LOG": str(copy_log),
        "STUB_CALL_LOG": str(call_log),
        "COMPONENT": component,
        "ENABLE_ACS_FALLBACK": enable_acs_fallback,
        # The pod's own identity; defaults to the account the ACS rule authorizes for the
        # component under test.
        "POD_SERVICE_ACCOUNT_NAME": (
            "its-pipeline-" + component if pod_service_account is None else pod_service_account
        ),
        "SNAPSHOT": json.dumps(
            {
                "components": [
                    {
                        # The Snapshot always names the component; the label may not.
                        "name": component or "image",
                        "containerImage": "quay.io/example/image@" + IMAGE_DIGEST,
                    }
                ]
            }
        ),
    }
    if now is not None:
        script = _with_queued_clock(script, tmp_path, bin_dir, env, now)
    script_path.write_text(script)
    if pod_service_account == "":
        del env["POD_SERVICE_ACCOUNT_NAME"]
    if budget is not None:
        env["NETWORK_BUDGET_SECONDS"] = str(budget)
    if without_timeout:
        # A PATH with bash but no coreutils timeout(1): the step must fail closed before it
        # makes any network call.
        tools = tmp_path / "tools"
        tools.mkdir()
        (tools / "bash").symlink_to(shutil.which("bash"))
        env["PATH"] = str(tools)

    proc = subprocess.run(
        ["bash", str(script_path)],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    error_file = workspace / "error"
    reports_dir = workspace / "reports"
    return {
        "error": error_file.read_text() if error_file.exists() else "",
        "fallback": (workspace / "fallback-needed").exists(),
        "reports": sorted(p.name for p in reports_dir.glob("*")) if reports_dir.exists() else [],
        "saved": {
            p.name: p.read_text()
            for p in (reports_dir.glob("*") if reports_dir.exists() else [])
        },
        "log": proc.stdout,
        "copies": copy_log.read_text(),
        "calls": [call for call in call_log.read_text().splitlines() if call],
    }


def _two_arch_image():
    return _index(_platform(_digest("b"), "amd64"), _platform(_digest("c"), "arm64"))


def test_fetch_reports_saves_one_report_per_scanned_manifest(tmp_path):
    plain, plain_blobs = _report_artifact(_digest("b"), _report())
    other, other_blobs = _report_artifact(_digest("c"), _report())
    result = _run_fetch_step(
        tmp_path,
        _two_arch_image(),
        _attestation_line(
            IMAGE_DIGEST,
            json.dumps({_digest("b"): _digest("1"), _digest("c"): _digest("2")}),
        )
        + "\n",
        {
            _digest("1"): (plain, plain_blobs),
            _digest("2"): (other, other_blobs),
        },
    )

    assert result["error"] == ""
    assert result["reports"] == ["report-1-1.json", "report-2-1.json"]
    assert all(json.loads(blob) == {"roxctl_new": []} for blob in result["saved"].values())


def test_fetch_reports_fails_when_a_scanned_manifest_has_no_report(tmp_path):
    plain, plain_blobs = _report_artifact(_digest("b"), _report())
    result = _run_fetch_step(
        tmp_path,
        _two_arch_image(),
        _attestation_line(IMAGE_DIGEST, json.dumps({_digest("b"): _digest("1")})) + "\n",
        {_digest("1"): (plain, plain_blobs)},
    )

    # One architecture with a report and one without is not a clean image.
    assert "reported no scan for " + _digest("c") in result["error"]
    assert "partial" in result["error"]
    assert result["reports"] == []


def test_fetch_reports_fails_when_a_report_is_attached_to_another_manifest(tmp_path):
    # The map names the report for the arm64 manifest, but the artifact is attached to
    # the amd64 manifest, so it is not that manifest's scan evidence.
    plain, plain_blobs = _report_artifact(_digest("b"), _report())
    other, other_blobs = _report_artifact(_digest("b"), _report())
    result = _run_fetch_step(
        tmp_path,
        _two_arch_image(),
        _attestation_line(
            IMAGE_DIGEST,
            json.dumps({_digest("b"): _digest("1"), _digest("c"): _digest("2")}),
        )
        + "\n",
        {
            _digest("1"): (plain, plain_blobs),
            _digest("2"): (other, other_blobs),
        },
    )

    assert "is attached to " + _digest("b") in result["error"]
    assert "names it for " + _digest("c") in result["error"]


def test_fetch_reports_fails_when_a_report_has_no_subject(tmp_path):
    subjectless, subjectless_blobs = _report_artifact(None, _report())
    result = _run_fetch_step(
        tmp_path,
        _index(_platform(_digest("b"), "amd64")),
        _attestation_line(IMAGE_DIGEST, json.dumps({_digest("b"): _digest("1")})) + "\n",
        {_digest("1"): (subjectless, subjectless_blobs)},
    )

    assert "is attached to no subject" in result["error"]


def test_fetch_reports_fails_when_the_map_names_a_manifest_of_another_image(tmp_path):
    plain, plain_blobs = _report_artifact(_digest("b"), _report())
    stray, stray_blobs = _report_artifact(_digest("9"), _report())
    result = _run_fetch_step(
        tmp_path,
        _index(_platform(_digest("b"), "amd64")),
        _attestation_line(
            IMAGE_DIGEST,
            json.dumps({_digest("b"): _digest("1"), _digest("9"): _digest("2")}),
        )
        + "\n",
        {_digest("1"): (plain, plain_blobs), _digest("2"): (stray, stray_blobs)},
    )

    assert "not a manifest roxctl-scan would scan for it" in result["error"]
    assert _digest("9") in result["error"]


def test_fetch_reports_fails_when_two_statements_disagree_about_one_manifest(tmp_path):
    plain, plain_blobs = _report_artifact(_digest("b"), _report())
    rival, rival_blobs = _report_artifact(_digest("b"), _report())
    result = _run_fetch_step(
        tmp_path,
        _index(_platform(_digest("b"), "amd64")),
        "\n".join(
            [
                _attestation_line(IMAGE_DIGEST, json.dumps({_digest("b"): _digest("1")})),
                _attestation_line(IMAGE_DIGEST, json.dumps({_digest("b"): _digest("2")})),
            ]
        )
        + "\n",
        {_digest("1"): (plain, plain_blobs), _digest("2"): (rival, rival_blobs)},
    )

    assert "more than one roxctl report for " + _digest("b") in result["error"]


def test_fetch_reports_kills_a_hung_fetch_and_reports_an_error(tmp_path):
    # A registry client that ignores SIGTERM: the TERM-then-KILL escalation ends the call
    # inside the window, so the step reports ERROR instead of hanging the task.
    result = _run_fetch_step(
        tmp_path,
        _two_arch_image(),
        _build_attestation(IMAGE_DIGEST) + "\n",
        {},
        budget=6,
        hang=True,
        now=[1000000, 1000000],
    )

    assert "network work window ran out while trying to read the manifest" in result["error"]
    assert result["copies"] == ""
    assert result["fallback"] is False


def test_fetch_reports_requires_timeout_before_any_network_call(tmp_path):
    # No unwrapped path: without timeout(1) a hung registry call could spend the whole task
    # timeout, so the step fails closed before it fetches anything.
    result = _run_fetch_step(
        tmp_path, _two_arch_image(), _build_attestation(IMAGE_DIGEST) + "\n", {},
        without_timeout=True,
    )

    assert "timeout(1) is missing from the task image" in result["error"]
    assert result["log"] == ""
    assert result["copies"] == ""
    assert result["fallback"] is False


@pytest.mark.parametrize(
    "component",
    [
        "base-image-cpu-torch2-15",
        "base-image-cuda-torch2-15",
        "base-image-rocm-torch2-15",
    ],
)
def test_fetch_reports_requests_the_acs_fallback_for_the_component_its_account(
    tmp_path, component
):
    # A Clair-only build: the build attestation is complete and its task inventory shows
    # clair-scan and no roxctl-scan, so there is no build report to read and the advisory
    # ACS scan may cover the image, because the pod runs as its-pipeline-<component>.
    result = _run_fetch_step(
        tmp_path,
        _two_arch_image(),
        _build_attestation(IMAGE_DIGEST) + "\n",
        {},
        component=component,
        enable_acs_fallback="true",
    )

    assert result["error"] == ""
    assert result["fallback"] is True
    assert result["reports"] == []
    assert "attests clair-scan and no roxctl-scan task" in result["log"]
    # The same manifests the build would have scanned are the ones to scan now.
    assert (tmp_path / "workspace" / "source-repo").read_text() == "quay.io/example/image"


def test_fetch_reports_finds_the_component_in_a_single_component_snapshot(tmp_path):
    # Without the component label the component comes from the Snapshot, and the account
    # check uses that same derived name.
    result = _run_fetch_step(
        tmp_path,
        _two_arch_image(),
        _build_attestation(IMAGE_DIGEST) + "\n",
        {},
        component="",
        enable_acs_fallback="true",
        pod_service_account="its-pipeline-image",
    )

    assert result["error"] == ""
    assert result["fallback"] is True
    assert "snapshot has a single component: image" in result["log"]


def test_fetch_reports_refuses_the_fallback_without_the_opt_in(tmp_path):
    # The default leaves the scan off, so the build report path stays available and a
    # Clair-only build is an explicit ERROR: no marker, and therefore no ACS scan.
    result = _run_fetch_step(
        tmp_path,
        _two_arch_image(),
        _build_attestation(IMAGE_DIGEST) + "\n",
        {},
    )

    assert "enable-acs-fallback is not 'true'" in result["error"]
    assert result["fallback"] is False
    assert result["reports"] == []
    # The registry was still read, so this is a refusal of the scan, not of the report path.
    assert [call for call in result["calls"] if call.startswith("skopeo inspect")]


@pytest.mark.parametrize(
    ("component", "pod_service_account", "expected_account"),
    [
        # The controller's own fallback: the shared runner is not authorized for ACS.
        (
            "base-image-cpu-torch2-15",
            "konflux-integration-runner",
            "its-pipeline-base-image-cpu-torch2-15",
        ),
        # The build's own account is not the ACS-authorized identity either.
        (
            "base-image-cpu-torch2-15",
            "build-pipeline-base-image-cpu-torch2-15",
            "its-pipeline-base-image-cpu-torch2-15",
        ),
        # Another component's account must not scan this component's image.
        (
            "base-image-cuda-torch2-15",
            "its-pipeline-base-image-cpu-torch2-15",
            "its-pipeline-base-image-cuda-torch2-15",
        ),
        # A pod with no ServiceAccount set runs as the namespace default.
        ("base-image-rocm-torch2-15", "default", "its-pipeline-base-image-rocm-torch2-15"),
        # A missing identity env must also produce a structured error.
        ("base-image-rocm-torch2-15", "", "its-pipeline-base-image-rocm-torch2-15"),
        # A name that only looks like the account is not accepted.
        (
            "base-image-rocm-torch2-15",
            "its-pipeline-base-image-rocm-torch2-15-extra",
            "its-pipeline-base-image-rocm-torch2-15",
        ),
    ],
)
def test_fetch_reports_fails_closed_when_the_pod_is_not_the_acs_authorized_account(
    tmp_path, component, pod_service_account, expected_account
):
    result = _run_fetch_step(
        tmp_path,
        _two_arch_image(),
        _build_attestation(IMAGE_DIGEST) + "\n",
        {},
        component=component,
        enable_acs_fallback="true",
        pod_service_account=pod_service_account,
    )

    assert f"the pod runs as ServiceAccount '{pod_service_account or 'none'}'" in result["error"]
    assert "only authorized for '" + expected_account + "'" in result["error"]
    assert result["fallback"] is False
    assert result["reports"] == []


def test_fetch_reports_refuses_an_unknown_opt_in_value_before_any_registry_request(tmp_path):
    # Only the two documented values are accepted, so a truthy-looking string cannot turn
    # the scan on.
    result = _run_fetch_step(
        tmp_path,
        _two_arch_image(),
        _build_attestation(IMAGE_DIGEST) + "\n",
        {},
        enable_acs_fallback="yes",
    )

    assert "enable-acs-fallback must be 'true' or 'false', got 'yes'" in result["error"]
    assert result["fallback"] is False
    assert result["calls"] == []


def test_fetch_reports_does_not_request_the_fallback_when_a_report_exists(tmp_path):
    amd64, amd64_blobs = _report_artifact(_digest("b"), _report())
    arm64, arm64_blobs = _report_artifact(_digest("c"), _report())
    result = _run_fetch_step(
        tmp_path,
        _two_arch_image(),
        _attestation_line(
            IMAGE_DIGEST,
            json.dumps({_digest("b"): _digest("1"), _digest("c"): _digest("2")}),
        )
        + "\n",
        {_digest("1"): (amd64, amd64_blobs), _digest("2"): (arm64, arm64_blobs)},
        enable_acs_fallback="true",
    )

    # Complete build report evidence is what Conforma reads, so ACS is never called, even
    # with the advisory scan enabled.
    assert result["error"] == ""
    assert result["fallback"] is False
    assert result["reports"] == ["report-1-1.json", "report-2-1.json"]


def test_fetch_reports_does_not_fall_back_when_roxctl_scan_published_no_reports(tmp_path):
    # roxctl-scan ran but published no REPORTS map: an invalid build report, which the
    # advisory scan must not paper over.
    result = _run_fetch_step(
        tmp_path,
        _two_arch_image(),
        _build_attestation(
            IMAGE_DIGEST,
            tasks=CLAIR_ONLY_TASKS + [{"name": "roxctl-scan", "status": "Succeeded", "results": []}],
        )
        + "\n",
        {},
        enable_acs_fallback="true",
    )

    assert "published no REPORTS map" in result["error"]
    assert result["fallback"] is False
    assert result["reports"] == []


def test_fetch_reports_does_not_fall_back_when_no_statement_names_the_image(tmp_path):
    # Nothing in the attestation describes this digest, so absence of a report is not
    # established and a re-scan could hide a retrieval problem.
    result = _run_fetch_step(
        tmp_path,
        _two_arch_image(),
        _build_attestation(_digest("f")) + "\n",
        {},
        enable_acs_fallback="true",
    )

    assert "no attestation statement names " + IMAGE_DIGEST in result["error"]
    assert result["fallback"] is False


def test_fetch_reports_does_not_fall_back_from_a_statement_that_is_not_provenance(tmp_path):
    # A digest-matched SBOM attestation says nothing about which tasks the build ran, so it
    # cannot establish that a roxctl report was never published.
    result = _run_fetch_step(
        tmp_path,
        _two_arch_image(),
        _sbom_attestation(IMAGE_DIGEST) + "\n",
        {},
        enable_acs_fallback="true",
    )

    assert "no supported SLSA build provenance statement names " + IMAGE_DIGEST in (
        result["error"]
    )
    assert result["fallback"] is False


@pytest.mark.parametrize(
    ("attestation", "expected"),
    [
        # Provenance predicate, but no buildConfig at all.
        (lambda: _build_attestation(IMAGE_DIGEST, build_config=False), "no readable task inventory"),
        # buildConfig present without a tasks array.
        (lambda: _build_attestation(IMAGE_DIGEST, tasks=None), "no readable task inventory"),
        # An empty task inventory proves nothing about what the build ran.
        (lambda: _build_attestation(IMAGE_DIGEST, tasks=[]), "no readable task inventory"),
        # Task entries the inventory cannot be read from.
        (
            lambda: _build_attestation(IMAGE_DIGEST, tasks=[{"ref": "task-clair-scan"}]),
            "no readable task inventory",
        ),
        (
            lambda: _build_attestation(IMAGE_DIGEST, tasks=[{"name": ""}]),
            "no readable task inventory",
        ),
        (
            lambda: _build_attestation(IMAGE_DIGEST, tasks=["clair-scan"]),
            "no readable task inventory",
        ),
        # A build of another shape is not the Clair-only build this fallback covers.
        (
            lambda: _build_attestation(IMAGE_DIGEST, tasks=[{"name": "clamav-scan"}]),
            "does not show a clair-scan task",
        ),
        # A statement that carries buildConfig but is not provenance is not a build either.
        (
            lambda: _build_attestation(
                IMAGE_DIGEST, predicate_type="https://example.com/unrelated/v1"
            ),
            "no supported SLSA build provenance statement names",
        ),
    ],
)
def test_fetch_reports_does_not_fall_back_without_a_readable_build_inventory(
    tmp_path, attestation, expected
):
    result = _run_fetch_step(
        tmp_path,
        _two_arch_image(),
        attestation() + "\n",
        {},
        enable_acs_fallback="true",
    )

    assert expected in result["error"]
    assert result["fallback"] is False


def test_fetch_reports_fails_when_the_clock_is_unreadable(tmp_path):
    result = _run_fetch_step(tmp_path, {}, "", {}, unreadable_clock=True)

    assert "could not read the monotonic clock" in result["error"]
    assert "Resolving the component image" not in result["log"]
    assert result["fallback"] is False


@pytest.mark.parametrize(
    ("attestation", "expected"),
    [
        # Exact task-name membership: punctuation in one name cannot create another.
        (
            lambda: _build_attestation(IMAGE_DIGEST, tasks=[{"name": "not clair-scan"}]),
            "does not show a clair-scan task",
        ),
        (
            lambda: _build_attestation(IMAGE_DIGEST, tasks=[{"name": "clair-scan-oci-ta"}]),
            "does not show a clair-scan task",
        ),
        (
            lambda: _build_attestation(IMAGE_DIGEST, tasks=[{"name": "build,clair-scan"}]),
            "does not show a clair-scan task",
        ),
        # Exact type selection: a lookalike prefix is not the supported Konflux shape, so
        # it cannot establish a Clair-only build either.
        (
            lambda: _build_attestation(
                IMAGE_DIGEST, predicate_type="https://slsa.dev/provenance/v0.2-rc1"
            ),
            "no supported SLSA build provenance statement names",
        ),
        (
            lambda: _build_attestation(
                IMAGE_DIGEST, statement_type="https://in-toto.io/Statement/v0.1-draft"
            ),
            "no supported SLSA build provenance statement names",
        ),
    ],
)
def test_fetch_reports_does_not_fall_back_on_lookalike_names_or_types(
    tmp_path, attestation, expected
):
    result = _run_fetch_step(
        tmp_path,
        _two_arch_image(),
        attestation() + "\n",
        {},
        enable_acs_fallback="true",
    )

    assert expected in result["error"]
    assert result["fallback"] is False


@pytest.mark.parametrize(
    "second_inventory",
    [
        # A second digest-matched build that shows no scan task at all.
        [{"name": "build-container-oci-ta"}],
        # A second build whose scanner task name is not clair-scan.
        [{"name": "clair-scan-oci-ta"}, {"name": "build-container-oci-ta"}],
    ],
)
def test_fetch_reports_does_not_fall_back_when_another_build_lacks_clair(
    tmp_path, second_inventory
):
    # Every matched build statement has to show Clair with no roxctl before an absence is
    # established; one that does not leaves the build's scanner evidence unknown.
    result = _run_fetch_step(
        tmp_path,
        _two_arch_image(),
        "\n".join(
            [
                _build_attestation(IMAGE_DIGEST),
                _build_attestation(IMAGE_DIGEST, tasks=second_inventory),
            ]
        )
        + "\n",
        {},
        enable_acs_fallback="true",
    )

    assert "does not show a clair-scan task" in result["error"]
    assert result["fallback"] is False


def test_fetch_reports_uses_supported_provenance_beside_an_unsupported_shape(tmp_path):
    # An unsupported SLSA shape cannot establish absence, but it does not stop supported
    # Clair-only provenance from doing so either.
    result = _run_fetch_step(
        tmp_path,
        _two_arch_image(),
        "\n".join(
            [
                _build_attestation(
                    IMAGE_DIGEST,
                    tasks=[{"name": "clair-scan"}, {"name": "build-container-oci-ta"}],
                    predicate_type="https://slsa.dev/provenance/v1",
                ),
                _build_attestation(IMAGE_DIGEST),
            ]
        )
        + "\n",
        {},
        enable_acs_fallback="true",
    )

    assert result["error"] == ""
    assert result["fallback"] is True


@pytest.mark.parametrize("extra_tasks", [[], [{}]])
def test_fetch_reports_does_not_fall_back_when_any_statement_names_roxctl_scan(
    tmp_path, extra_tasks
):
    # Known scanner evidence in a statement of an unsupported shape still rules the
    # fallback out: an absence must never hide roxctl-scan evidence.
    result = _run_fetch_step(
        tmp_path,
        _two_arch_image(),
        "\n".join(
            [
                _build_attestation(IMAGE_DIGEST),
                _build_attestation(
                    IMAGE_DIGEST,
                    tasks=[{"name": "roxctl-scan", "results": []}, *extra_tasks],
                    predicate_type="https://slsa.dev/provenance/v1",
                ),
            ]
        )
        + "\n",
        {},
        enable_acs_fallback="true",
    )

    assert "unsupported provenance shape names roxctl-scan" in result["error"]
    assert result["fallback"] is False


@pytest.mark.parametrize("extra_predicate_fields", [{}, {"buildConfig": "unrelated"}])
def test_fetch_reports_ignores_unrelated_attestations_beside_the_build(
    tmp_path, extra_predicate_fields
):
    # An unrelated attestation must not prevent fallback from the build provenance.
    unrelated = _sbom_attestation(IMAGE_DIGEST, **extra_predicate_fields)
    result = _run_fetch_step(
        tmp_path,
        _two_arch_image(),
        "\n".join([unrelated, _build_attestation(IMAGE_DIGEST)]) + "\n",
        {},
        enable_acs_fallback="true",
    )

    assert result["error"] == ""
    assert result["fallback"] is True


def test_fetch_reports_does_not_fall_back_when_build_statements_disagree_about_roxctl(
    tmp_path,
):
    # One statement says the build had roxctl-scan, another does not: the evidence
    # conflicts, so neither establishes an absence.
    result = _run_fetch_step(
        tmp_path,
        _two_arch_image(),
        "\n".join(
            [
                _build_attestation(IMAGE_DIGEST),
                _build_attestation(
                    IMAGE_DIGEST,
                    tasks=[{"name": "clair-scan"}, {"name": "roxctl-scan", "results": []}],
                ),
            ]
        )
        + "\n",
        {},
        enable_acs_fallback="true",
    )

    assert "names roxctl-scan but published no REPORTS map" in result["error"]
    assert result["fallback"] is False


ROXCTL_STUB = '''#!/usr/bin/env python3
"""Stand-in for roxctl: records calls and serves fixture ACS scans."""
import json
import os
import signal
import sys
import time

args = sys.argv[1:]
with open(os.environ["STUB_ROXCTL_LOG"], "a") as log:
    log.write(" ".join(args) + "\\n")

fixtures = json.load(open(os.environ["STUB_ROXCTL_REGISTRY"]))
if args[:3] == ["central", "m2m", "exchange"]:
    sys.exit(1 if fixtures["exchange_fails"] else 0)
if args[:2] == ["image", "scan"]:
    if fixtures["scan_hangs"]:
        # A client that ignores SIGTERM, so only kill escalation can end it.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        time.sleep(300)
    image = next(a for a in args if a.startswith("--image="))[len("--image="):]
    report = fixtures["scans"].get(image.rsplit("@", 1)[1])
    if report is None or fixtures["scan_fails"]:
        sys.exit(3)
    sys.stdout.write(report)
    sys.exit(0)
sys.exit("unsupported call: %s" % (args,))
'''


UPTIME_STUB = '''#!/usr/bin/env python3
"""Read queued monotonic seconds in the format of /proc/uptime."""
import os

queue = os.environ["STUB_NOW_FILE"]
values = [value for value in open(queue).read().split() if value]
now = values[0]
if len(values) > 1:
    open(queue, "w").write("\\n".join(values[1:]))
if now != "unreadable":
    print(f"{now}.00 0.00")
'''


def _with_queued_clock(script, tmp_path, bin_dir, env, now):
    """Make deadline arithmetic deterministic without replacing coreutils timeout."""
    queue = tmp_path / "now"
    queue.write_text("\n".join(str(value) for value in now))
    clock = bin_dir / "test-uptime"
    clock.write_text(UPTIME_STUB)
    clock.chmod(0o755)
    env["STUB_NOW_FILE"] = str(queue)
    return script.replace("< /proc/uptime", "< <(test-uptime)")


def _uptime_seconds():
    return int(Path("/proc/uptime").read_text().split()[0].split(".")[0])


def _run_acs_step(
    tmp_path,
    expected,
    fallback=True,
    scans=None,
    exchange_fails=False,
    scan_fails=False,
    scan_hangs=False,
    deadline=None,
    now=None,
    without_timeout=False,
    with_roxctl=True,
):
    """Run the acs-fallback-scan script with roxctl replaced by a fixture stub."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "source-repo").write_text("quay.io/example/image")
    (workspace / "expected-digests").write_text("".join(d + "\n" for d in expected))
    # What the fetch step records: one monotonic deadline shared by both steps.
    window = _uptime_seconds() + 2700 if deadline is None else deadline
    if window != "absent":
        (workspace / "deadline").write_text(str(window))
    if fallback:
        (workspace / "fallback-needed").write_text("")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    roxctl = bin_dir / "roxctl"
    if with_roxctl:
        roxctl.write_text(ROXCTL_STUB)
        roxctl.chmod(0o755)
    registry = tmp_path / "scans.json"
    registry.write_text(
        json.dumps(
            {
                "scans": scans or {},
                "exchange_fails": exchange_fails,
                "scan_fails": scan_fails,
                "scan_hangs": scan_hangs,
            }
        )
    )
    calls = tmp_path / "roxctl.log"
    calls.write_text("")

    script = _step("acs-fallback-scan")["script"].replace("/workspace", str(workspace))
    script_path = tmp_path / "acs-fallback-scan.sh"

    env = {
        "PATH": str(bin_dir) + ":" + os.environ["PATH"],
        "STUB_ROXCTL_LOG": str(calls),
        "STUB_ROXCTL_REGISTRY": str(registry),
        "ROX_ENDPOINT": "https://acs.example",
    }
    if now is not None:
        script = _with_queued_clock(script, tmp_path, bin_dir, env, now)
    script_path.write_text(script)
    if without_timeout:
        # A PATH with the tools the step needs but no coreutils timeout(1).
        tools = tmp_path / "tools"
        tools.mkdir()
        for tool in ("cat", "mkdir", "bash", "env", "python3"):
            (tools / tool).symlink_to(shutil.which(tool))
        env["PATH"] = str(bin_dir) + ":" + str(tools)

    # A hung stub must never be able to hang the suite: the script has to end on its own.
    proc = subprocess.run(
        ["bash", str(script_path)],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    acs_dir = workspace / "acs"
    error_file = workspace / "error"
    return {
        "error": error_file.read_text() if error_file.exists() else "",
        "calls": [call for call in calls.read_text().splitlines() if call],
        "scans": sorted(p.name for p in acs_dir.glob("*.json")) if acs_dir.exists() else [],
        "log": proc.stdout,
        "env_path": env["PATH"],
    }


def _acs_scan(manifest_digest, components, notes=(), scan_notes=(), report_id=None):
    return json.dumps(
        {
            "id": report_id or manifest_digest,
            "name": "quay.io/example/image@" + manifest_digest,
            "notes": list(notes),
            "scan": {
                "operatingSystem": "rhel:9",
                "scanTime": "2026-01-01T00:00:00Z",
                "components": list(components),
                "notes": list(scan_notes),
            },
        }
    )


def _acs_component(name, version="1.0-1.el9", vulns=(), source="rpm"):
    return {"name": name, "version": version, "source": source, "vulns": list(vulns)}


def _acs_vuln(cve, severity="IMPORTANT_VULNERABILITY_SEVERITY", fixed_by="", advisories=()):
    return {
        "cve": cve,
        "severity": severity,
        "fixedBy": fixed_by,
        "advisory": [{"name": name, "link": "https://example/" + name} for name in advisories],
    }


def test_acs_fallback_scans_each_manifest_of_the_image_once(tmp_path):
    result = _run_acs_step(
        tmp_path,
        [_digest("b"), _digest("c")],
        scans={
            _digest("b"): _acs_scan(_digest("b"), [_acs_component("glibc")]),
            _digest("c"): _acs_scan(_digest("c"), [_acs_component("glibc")]),
        },
    )

    assert result["error"] == ""
    exchanges = [call for call in result["calls"] if call.startswith("central m2m exchange")]
    scans = [call for call in result["calls"] if call.startswith("image scan")]
    assert len(exchanges) == 1
    assert "--token-file=/service-account-token/token" in exchanges[0]
    assert len(scans) == 2
    assert "--image=quay.io/example/image@" + _digest("b") in scans[0]
    assert "--image=quay.io/example/image@" + _digest("c") in scans[1]
    # Non-forced, like the acs-scan-diff build mode: a cached scan is why this is advisory.
    assert all("--force" not in call for call in scans)
    assert result["scans"] == ["b" * 64 + ".json", "c" * 64 + ".json"]


def test_acs_fallback_does_not_run_when_the_build_report_is_present(tmp_path):
    result = _run_acs_step(tmp_path, [_digest("b")], fallback=False)

    assert result["calls"] == []
    assert result["scans"] == []
    assert result["error"] == ""


def test_acs_fallback_reports_a_scanner_image_without_the_acs_client(tmp_path):
    # scanner-image is a caller-chosen parameter, so an image without roxctl has to fail
    # with its own message instead of an unexplained token-exchange error.
    result = _run_acs_step(tmp_path, [_digest("b")], with_roxctl=False)

    assert "scanner-image does not provide roxctl" in result["error"]
    assert result["calls"] == []


def test_acs_fallback_reports_a_failed_token_exchange_as_an_error(tmp_path):
    result = _run_acs_step(tmp_path, [_digest("b")], exchange_fails=True)

    assert "could not exchange the ServiceAccount token" in result["error"]
    assert [call for call in result["calls"] if call.startswith("image scan")] == []


def test_acs_fallback_reports_a_failed_scan_as_an_error(tmp_path):
    result = _run_acs_step(tmp_path, [_digest("b")], scan_fails=True)

    assert "the advisory ACS scan of quay.io/example/image@" + _digest("b") + " failed" in (
        result["error"]
    )


def test_acs_fallback_reports_an_empty_scan_as_an_error(tmp_path):
    result = _run_acs_step(tmp_path, [_digest("b")], scans={_digest("b"): ""})

    assert "returned no scan report" in result["error"]


def test_acs_fallback_bounds_each_call_by_the_shared_work_window(tmp_path):
    result = _run_acs_step(
        tmp_path,
        [_digest("b"), _digest("c")],
        scans={
            _digest("b"): _acs_scan(_digest("b"), [_acs_component("glibc")]),
            _digest("c"): _acs_scan(_digest("c"), [_acs_component("glibc")]),
        },
        deadline=1000060,
        # The clock does not move, so every call sees the whole window left.
        now=[1000000, 1000000, 1000000],
    )

    assert result["error"] == ""
    scans = [call for call in result["calls"] if call.startswith("image scan")]
    assert len(scans) == 2
    # 60s left, less the 5s TERM-to-KILL grace reserved for the call.
    assert all("--timeout=55s" in call for call in scans)
    assert "55s of the network work window left" in result["log"]


def test_acs_fallback_caps_one_call_at_the_thirty_minute_client_timeout(tmp_path):
    # A window larger than the acs-scan-diff client timeout does not extend a single call.
    result = _run_acs_step(
        tmp_path,
        [_digest("b")],
        scans={_digest("b"): _acs_scan(_digest("b"), [_acs_component("glibc")])},
        deadline=1003600,
        now=[1000000, 1000000, 1000000],
    )

    scans = [call for call in result["calls"] if call.startswith("image scan")]
    assert "--timeout=1800s" in scans[0]


def test_acs_fallback_reports_an_exhausted_window_before_the_exchange_as_an_error(tmp_path):
    result = _run_acs_step(tmp_path, [_digest("b")], deadline=999, now=[1000000])

    assert result["calls"] == []
    assert "network work window ran out before it could exchange the ServiceAccount token" in (
        result["error"]
    )


def test_acs_fallback_reports_an_exhausted_window_before_a_scan_as_an_error(tmp_path):
    # The exchange succeeds, then the queued clock says the window is gone.
    result = _run_acs_step(
        tmp_path,
        [_digest("b")],
        scans={_digest("b"): _acs_scan(_digest("b"), [_acs_component("glibc")])},
        deadline=1000050,
        now=[1000000, 1000100],
    )

    assert [call for call in result["calls"] if call.startswith("image scan")] == []
    assert "ran out before it could scan quay.io/example/image@" + _digest("b") in result["error"]


def test_acs_fallback_does_not_start_another_client_when_the_clock_fails(tmp_path):
    result = _run_acs_step(
        tmp_path, [_digest("b")], deadline=1000050, now=[1000000, "unreadable"]
    )

    assert len(result["calls"]) == 1
    assert result["calls"][0].startswith("central m2m exchange")
    assert "could not read the monotonic clock" in result["error"]


def test_acs_fallback_reports_an_unreadable_work_window_as_an_error(tmp_path):
    result = _run_acs_step(tmp_path, [_digest("b")], deadline="soon")

    assert result["calls"] == []
    assert "network work window recorded by the fetch step is unreadable" in result["error"]


def test_acs_fallback_reports_a_missing_work_window_as_an_error(tmp_path):
    result = _run_acs_step(tmp_path, [_digest("b")], deadline="absent")

    assert result["calls"] == []
    assert "network work window recorded by the fetch step is unreadable" in result["error"]


def test_acs_fallback_requires_timeout_before_touching_acs(tmp_path):
    # No unwrapped path: without timeout(1) the scan cannot be bounded, so it never starts.
    result = _run_acs_step(tmp_path, [_digest("b")], without_timeout=True)

    assert shutil.which("timeout", path=result["env_path"]) is None
    assert result["calls"] == []
    assert "timeout(1) is missing" in result["error"]


def test_acs_fallback_skips_the_timeout_requirement_when_no_scan_is_needed(tmp_path):
    # The build report path never needs timeout(1) for ACS: the step does nothing.
    result = _run_acs_step(tmp_path, [_digest("b")], fallback=False, without_timeout=True)

    assert result["calls"] == []
    assert result["error"] == ""


def test_acs_fallback_kills_a_hung_client_and_reports_an_error(tmp_path):
    # A client that ignores SIGTERM: only the TERM-then-KILL escalation ends the call, and
    # the step still writes an ERROR result instead of the task being killed by its timeout.
    result = _run_acs_step(
        tmp_path,
        [_digest("b")],
        scan_hangs=True,
        deadline=1000008,
        now=[1000000, 1000000],
    )

    assert "network work window" in result["error"]
    assert "scanning quay.io/example/image@" + _digest("b") in result["error"]

    report = _run_report_step(
        tmp_path / "report",
        {},
        fallback=True,
        expected=[_digest("b")],
        error=result["error"],
    )
    assert report["test_output"]["result"] == "ERROR"
    assert report["test_output"]["note"] == result["error"].strip()
    assert report["cve_count"] == "0"


@pytest.mark.parametrize(("enforce", "outcome"), [("true", "FAILURE"), ("false", "WARNING")])
def test_fallback_findings_honor_enforce_without_becoming_release_evidence(
    tmp_path, enforce, outcome
):
    result = _run_report_step(
        tmp_path,
        {},
        enforce=enforce,
        fallback=True,
        expected=[_digest("b")],
        acs={
            _digest("b"): _acs_scan(
                _digest("b"),
                [
                    _acs_component(
                        "openssl",
                        "1.2.2-1.el9",
                        [
                            _acs_vuln(
                                "CVE-2025-0001",
                                "CRITICAL_VULNERABILITY_SEVERITY",
                                "0:1.2.3-1.el9",
                                ["RHSA-2025:0001"],
                            )
                        ],
                    )
                ],
            )
        },
    )

    # enforce controls the test result, not the advisory findings' release meaning.
    assert result["test_output"]["result"] == outcome
    assert result["test_output"]["warnings"] == int(outcome == "WARNING")
    assert result["test_output"]["failures"] == int(outcome == "FAILURE")
    assert result["cve_count"] == "1"
    assert result["cve_summary"] == (
        "Critical=1 patched=1 unpatched=0 advisory=1 blocking=0 pending=0"
    )
    assert "not blocking" in result["test_output"]["note"]
    assert "Clair's release evidence is unchanged" in result["test_output"]["note"]
    assert "ITS only" in result["log"]
    assert "CVE-2025-0001" in result["log"]
    assert "RHSA-2025:0001" in result["log"]
    assert result["scanned_image"] == "quay.io/example/image@" + IMAGE_DIGEST


def test_fallback_normalizes_acs_findings_like_a_build_report(tmp_path):
    acs = _run_report_step(
        tmp_path / "acs-source",
        {},
        fallback=True,
        expected=[_digest("b")],
        acs={
            _digest("b"): _acs_scan(
                _digest("b"),
                [
                    _acs_component(
                        "openssl",
                        "1.2.2-1.el9",
                        [
                            _acs_vuln(
                                "CVE-2025-0001",
                                "CRITICAL_VULNERABILITY_SEVERITY",
                                "0:1.2.3-1.el9",
                            )
                        ],
                    ),
                    _acs_component(
                        "glibc", "2.34", [_acs_vuln("CVE-2025-0002", "IMPORTANT_VULNERABILITY_SEVERITY")]
                    ),
                ],
            )
        },
    )
    build = _run_report_step(
        tmp_path / "build-source",
        {
            "report-1-1.json": _report(
                {
                    "cve": "CVE-2025-0001",
                    "severity": "CRITICAL_VULNERABILITY_SEVERITY",
                    "fixedBy": "0:1.2.3-1.el9",
                    "components": [{"component": "openssl", "version": "1.2.2-1.el9"}],
                },
                {
                    "cve": "CVE-2025-0002",
                    "severity": "IMPORTANT_VULNERABILITY_SEVERITY",
                    "fixedBy": "",
                    "components": [{"component": "glibc", "version": "2.34"}],
                },
            )
        },
    )

    # The advisory scan and the build report reach the formatter in the same shape: the
    # only difference is that advisory matches are not counted as blocking.
    assert acs["cve_count"] == build["cve_count"] == "1"
    assert acs["cve_summary"].split(" advisory=")[0] == build["cve_summary"].split(
        " blocking="
    )[0]
    assert build["cve_summary"].endswith("blocking=1 pending=0")
    assert acs["cve_summary"].endswith("advisory=1 blocking=0 pending=0")
    assert acs["test_output"]["result"] == build["test_output"]["result"] == "WARNING"
    assert "advisory ACS scan" in acs["log"]
    assert "advisory ACS scan" not in build["log"]


def test_fallback_requires_a_complete_scan_of_every_architecture(tmp_path):
    result = _run_report_step(
        tmp_path,
        {},
        fallback=True,
        expected=[_digest("b"), _digest("c")],
        acs={_digest("b"): _acs_scan(_digest("b"), [_acs_component("glibc")])},
    )

    # One architecture scanned and one not is incomplete evidence, never a clean image.
    assert result["test_output"]["result"] == "ERROR"
    assert "incomplete for " + _digest("c") in result["test_output"]["note"]
    assert result["cve_count"] == "0"


def test_fallback_scan_of_another_manifest_digest_is_an_error(tmp_path):
    result = _run_report_step(
        tmp_path,
        {},
        fallback=True,
        expected=[_digest("b")],
        acs={
            _digest("b"): _acs_scan(
                _digest("b"), [_acs_component("glibc")], report_id=_digest("9")
            )
        },
    )

    assert result["test_output"]["result"] == "ERROR"
    assert "does not match the requested manifest digest" in result["test_output"]["note"]


def test_fallback_scan_without_a_package_inventory_is_an_error(tmp_path):
    result = _run_report_step(
        tmp_path,
        {},
        fallback=True,
        expected=[_digest("b")],
        acs={_digest("b"): _acs_scan(_digest("b"), [])},
    )

    assert result["test_output"]["result"] == "ERROR"
    assert "no package inventory" in result["test_output"]["note"]


@pytest.mark.parametrize("note", ["MISSING_SCAN_DATA", False, 0.0])
def test_fallback_scan_with_incomplete_coverage_is_an_error(tmp_path, note):
    result = _run_report_step(
        tmp_path,
        {},
        fallback=True,
        expected=[_digest("b")],
        acs={
            _digest("b"): _acs_scan(
                _digest("b"), [_acs_component("glibc")], scan_notes=[note]
            )
        },
    )

    assert result["test_output"]["result"] == "ERROR"
    assert "incomplete or unavailable scan coverage" in result["test_output"]["note"]


def test_a_failed_fallback_scan_never_looks_like_a_clean_image(tmp_path):
    # What the task sees when the ACS step ran, failed and recorded its failure.
    note = (
        "the advisory ACS scan of quay.io/example/image@" + _digest("b") + " failed"
    )
    result = _run_report_step(
        tmp_path,
        {},
        fallback=True,
        expected=[_digest("b")],
        error=note,
    )

    assert result["test_output"]["result"] == "ERROR"
    assert result["test_output"]["note"] == note
    assert result["cve_count"] == "0"


PUBLISH_VERBS = re.compile(
    r"\b(?:oras|cosign\s+attach|cosign\s+sign|oc\s+(?:apply|patch|annotate|create|replace)"
    r"|kubectl)\b"
)


def test_the_task_cannot_attach_a_report_or_change_the_image_or_snapshot():
    scripts = {
        step["name"]: step["script"] for step in _task()["spec"]["steps"] if "script" in step
    }
    for name, script in scripts.items():
        code = "\n".join(
            line for line in script.splitlines() if not line.lstrip().startswith("#")
        )
        match = PUBLISH_VERBS.search(code)
        assert match is None, (name, match.group(0))

    # The one registry read copies a report artifact into a local OCI layout.
    copies = re.findall(r"skopeo copy[^;|]*", scripts["fetch-reports"].replace("\\\n", " "))
    assert copies
    for copy in copies:
        assert "oci:${oci_dir}:latest" in copy, copy

    # The advisory scan writes inside the task workspace only, and cannot see the
    # Snapshot at all.
    acs = scripts["acs-fallback-scan"]
    workspace_vars = set(re.findall(r"(?m)^\s*(\w+)=[\"']?/workspace/", acs))
    targets = [
        target.strip("\"'")
        for target in re.findall(r">\s*(\"[^\"]+\"|[^\s;)]+)", acs)
    ]
    assert targets
    for target in targets:
        if target == "/dev/null" or target.startswith("/workspace/"):
            continue
        assert target.startswith("${") and target[2:-1] in workspace_vars, target
    assert "SNAPSHOT" not in acs


def test_fallback_reports_a_valid_scan_with_no_findings_as_success(tmp_path):
    # Packages with no vulnerabilities and an omitted vulns array are both real zero-finding
    # scans, not errors: protobuf JSON omits empty repeated fields.
    result = _run_report_step(
        tmp_path,
        {},
        fallback=True,
        expected=[_digest("b")],
        acs={
            _digest("b"): _acs_scan(
                _digest("b"),
                [
                    _acs_component("glibc", "2.34"),
                    {"name": "openssl", "version": "3.0.7", "source": "rpm"},
                ],
            )
        },
    )

    assert result["test_output"]["result"] == "SUCCESS"
    assert result["cve_count"] == "0"
    assert "advisory ACS scan" in result["test_output"]["note"]
    assert "Parsed 1 advisory ACS scan(s), 0 distinct findings" in result["log"]


def test_fallback_keeps_the_protobuf_default_severity_and_missing_fix(tmp_path):
    # An omitted severity is the protobuf default, UNKNOWN_VULNERABILITY_SEVERITY, and an
    # omitted fixedBy means no fix: both stay legitimate and must still be reported.
    vuln = _acs_vuln("CVE-2025-0002")
    del vuln["severity"]
    del vuln["fixedBy"]
    result = _run_report_step(
        tmp_path,
        {},
        unpatched="Unknown",
        fallback=True,
        expected=[_digest("b")],
        acs={_digest("b"): _acs_scan(_digest("b"), [_acs_component("glibc", vulns=[vuln])])},
    )

    assert result["test_output"]["result"] == "WARNING"
    assert result["cve_count"] == "1"
    assert "Unknown=1" in result["cve_summary"]


@pytest.mark.parametrize(
    "severity",
    [
        # A future or bogus enum name would land in the Unknown bucket and be filtered.
        "SEVERE_VULNERABILITY_SEVERITY",
        # A field of the wrong type is not a severity at all.
        {"name": "CRITICAL_VULNERABILITY_SEVERITY"},
        3,
    ],
)
def test_fallback_rejects_a_malformed_severity_instead_of_reporting_clean(
    tmp_path, severity
):
    vuln = _acs_vuln("CVE-2025-0001", "CRITICAL_VULNERABILITY_SEVERITY", "0:1.2.3-1.el9")
    vuln["severity"] = severity
    result = _run_report_step(
        tmp_path,
        {},
        fallback=True,
        expected=[_digest("b")],
        acs={_digest("b"): _acs_scan(_digest("b"), [_acs_component("openssl", vulns=[vuln])])},
    )

    assert result["test_output"]["result"] == "ERROR"
    assert "unmapped severity" in result["test_output"]["note"]
    assert "CVE-2025-0001" in result["test_output"]["note"]
    assert result["cve_count"] == "0"


@pytest.mark.parametrize("severity", [None, [], False, 0])
def test_fallback_rejects_an_explicitly_present_but_unusable_severity(tmp_path, severity):
    # Present-but-empty values are not absent: the protobuf default only applies when the
    # field is missing, so at the stock thresholds this must not become a clean result.
    vuln = _acs_vuln("CVE-2025-0001", "CRITICAL_VULNERABILITY_SEVERITY", "0:1.2.3-1.el9")
    vuln["severity"] = severity
    result = _run_report_step(
        tmp_path,
        {},
        fallback=True,
        expected=[_digest("b")],
        acs={_digest("b"): _acs_scan(_digest("b"), [_acs_component("openssl", vulns=[vuln])])},
    )

    assert result["test_output"]["result"] == "ERROR"
    assert "unmapped severity" in result["test_output"]["note"]
    assert "CVE-2025-0001" in result["test_output"]["note"]
    assert result["cve_count"] == "0"


@pytest.mark.parametrize("fixed_by", [{"version": "1.2.3"}, 3, ["1.2.3"]])
def test_fallback_rejects_a_malformed_fixed_by_instead_of_reporting_clean(tmp_path, fixed_by):
    vuln = _acs_vuln("CVE-2025-0001", "CRITICAL_VULNERABILITY_SEVERITY")
    vuln["fixedBy"] = fixed_by
    result = _run_report_step(
        tmp_path,
        {},
        fallback=True,
        expected=[_digest("b")],
        acs={_digest("b"): _acs_scan(_digest("b"), [_acs_component("openssl", vulns=[vuln])])},
    )

    assert result["test_output"]["result"] == "ERROR"
    assert "non-string fixedBy" in result["test_output"]["note"]
    assert result["cve_count"] == "0"


@pytest.mark.parametrize("fixed_by", [None, [], False, 0])
def test_fallback_rejects_an_explicitly_present_but_unusable_fixed_by(tmp_path, fixed_by):
    # A present-but-empty fixedBy is not an absent one: the fix state decides the bucket,
    # so at the stock thresholds it must be an ERROR rather than a patched or clean result.
    vuln = _acs_vuln("CVE-2025-0001", "CRITICAL_VULNERABILITY_SEVERITY")
    vuln["fixedBy"] = fixed_by
    result = _run_report_step(
        tmp_path,
        {},
        fallback=True,
        expected=[_digest("b")],
        acs={_digest("b"): _acs_scan(_digest("b"), [_acs_component("openssl", vulns=[vuln])])},
    )

    assert result["test_output"]["result"] == "ERROR"
    assert "non-string fixedBy" in result["test_output"]["note"]
    assert result["cve_count"] == "0"


def test_a_build_report_with_an_unmapped_severity_still_follows_the_policy(tmp_path):
    # Build report findings keep Conforma's own mapping, which is not this task's call.
    result = _run_report_step(
        tmp_path,
        {
            "report-1-1.json": _report(
                {
                    "cve": "CVE-2025-0001",
                    "severity": "UNEXPECTED_VULNERABILITY_SEVERITY",
                    "fixedBy": "",
                    "components": [{"component": "glibc", "version": "2.34"}],
                }
            )
        },
        unpatched="Unknown",
    )

    assert result["test_output"]["result"] == "WARNING"
    assert "Unknown=1" in result["cve_summary"]


@pytest.mark.parametrize(
    ("advisory", "has_name"),
    [
        ({"name": "RHSA-2025:0001"}, True),
        ([{"name": "RHSA-2025:0001"}, {"name": 42}, {}], True),
        (42, False),
        ({"name": 42}, False),
        ({"name": ""}, False),
    ],
)
def test_fallback_keeps_a_finding_whatever_shape_acs_uses_for_its_advisory(
    tmp_path, advisory, has_name
):
    # Advisory metadata is display-only, unlike the CVE, its severity and its fix state.
    vuln = _acs_vuln("CVE-2025-0001", "CRITICAL_VULNERABILITY_SEVERITY", "0:1.2.3-1.el9")
    vuln["advisory"] = advisory
    result = _run_report_step(
        tmp_path,
        {},
        fallback=True,
        expected=[_digest("b")],
        acs={_digest("b"): _acs_scan(_digest("b"), [_acs_component("openssl", vulns=[vuln])])},
    )

    assert result["test_output"]["result"] == "WARNING"
    assert result["cve_count"] == "1"
    assert ("RHSA-2025:0001" in result["log"]) is has_name
