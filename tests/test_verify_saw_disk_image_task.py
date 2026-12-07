"""Tests of the task verify-saw-disk-image.

The task is cloud agnostic. It boots the disk-image container on an SNC cluster
and checks the contract inside the guest. The pipeline that calls it lives in
pipelines/saw-golden-image-its-aws.yaml, and its own module holds the tests of
the pipeline wiring.
"""

from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parent.parent
VERIFY_TASK = ROOT / "tasks" / "verify-saw-disk-image.yaml"


def _load(path):
    return yaml.safe_load(path.read_text())


def _step(name):
    for step in _load(VERIFY_TASK)["spec"]["steps"]:
        if step["name"] == name:
            return step
    raise AssertionError(f"no step {name}")


def test_the_node_must_support_hardware_virtualization():
    # A node without /dev/kvm accepts the VirtualMachine and then never boots it.
    # The kvm device plugin resource is the evidence of the device. Fail with the
    # cause, before the boot wait.
    script = _step("deploy")["script"]
    assert 'devices.kubevirt.io/kvm' in script
    assert "no node exposes the devices.kubevirt.io/kvm resource" in script
    assert script.index('devices.kubevirt.io/kvm') < script.index("Creating the VirtualMachine")

def test_the_guest_starts_from_the_artifact():
    # The production path: CDI imports the OCI artifact, KubeVirt boots it.
    script = _step("deploy")["script"]
    assert "kind: VirtualMachine" in script
    assert "dataVolumeTemplates:" in script
    assert "url: docker://${CONTAINER_IMAGE}" in script
    assert "secretRef: saw-pull-secret" in script
    assert "contentType: kubevirt" in script

def test_the_import_reads_the_registry_credential_of_the_image():
    # CDI reads a registry source with an opaque secret that holds the user and
    # the password. A dockerconfigjson secret stopped the import pod on the run
    # of 2026-11-26 with "couldn't find key accessKeyId in Secret", and the
    # import waited for ever.
    script = _step("deploy")["script"]
    assert "--from-literal=accessKeyId=" in script
    assert "--from-literal=secretKey=" in script
    assert "kubernetes.io/dockerconfigjson" not in script
    # The entry comes from the pull secret. A Konflux namespace pull secret
    # names the repository, not the host, so the lookup takes the longest key
    # that prefixes the reference. A host-only lookup found no entry, the import
    # went anonymous, and quay answered "unauthorized".
    assert "${CONTAINER_IMAGE#docker://}" in script
    assert "startswith($x.n" in script
    # A public image needs no credential, so the reference is optional.
    assert "${secret_ref}" in script

def test_the_guest_checks_use_root_and_the_deployment_filesystem():
    # The guest run of 2026-11-26 passed 14 checks of 16, and both failures came
    # from the checks: bootc status refuses to report for a user that is not
    # root, and df / reports the composefs overlay of a few MiB, not the
    # filesystem that holds the deployment.
    script = _step("verify")["script"]
    assert "sudo -n bootc status --json" in script
    assert "df -BG --output=size /sysroot" in script
    assert "df -h /sysroot" in script
    assert "df -BG --output=size / |" not in script

def test_the_pull_secret_comes_from_the_pod_environment():
    # The deploy step switches KUBECONFIG to the SNC cluster. A kubectl read of
    # the tenant secret would then reach the wrong cluster.
    deploy = _step("deploy")
    env = {item["name"]: item for item in deploy["env"]}
    ref = env["PULL_SECRET_JSON"]["valueFrom"]["secretKeyRef"]
    assert ref["name"] == "$(params.pull-secret-name)"
    assert ref["key"] == ".dockerconfigjson"
    assert 'kubectl get secret "${PULL_SECRET_NAME}"' not in deploy["script"]

def test_the_guest_is_reachable_through_the_api_server():
    # The task pod lives outside the SNC cluster, so SSH goes through a tunnel.
    script = _step("verify")["script"]
    assert "kubectl port-forward" in script
    assert "svc/saw-golden-ssh 2222:22" in script
    assert "127.0.0.1" in script

def test_the_guest_waits_for_the_cdi_import():
    script = _step("deploy")["script"]
    assert 'Failed) echo "ERROR: the CDI import failed"' in script
    assert 'if [ "${phase:-}" != "Succeeded" ]' in script

def test_verify_task_maps_the_architecture_of_the_node():
    # The artifact is a multi-arch list. skopeo must read the node manifest,
    # else it inspects the list and finds no labels.
    script = _step("verify")["script"]
    assert "nodeInfo.architecture" in script
    assert '--override-arch "${arch}"' in script

def test_a_missing_tool_does_not_look_like_a_bad_artifact():
    # skopeo and jq come from the step image. When either is absent, the label
    # stays unread and the failure must name the tool, not the artifact.
    script = _step("verify")["script"]
    assert "command -v skopeo" in script
    assert "command -v jq" in script
    assert "the step image has no skopeo or no jq" in script
    assert script.index("command -v skopeo") < script.index("label=$(skopeo")

def test_report_step_is_fail_closed():
    script = _step("report")["script"]

    # A run without a check line must not report success.
    assert "if passed + failed == 0:" in script
    for field in ("result", "timestamp", "successes", "failures", "warnings", "note"):
        assert f'"{field}"' in script
    assert '"SUCCESS" if failed == 0 else "FAILURE"' in script
    assert 'result = "WARNING"' in script

def test_the_report_step_reads_the_step_log():
    # Tekton steps do not share stdout, so the checks travel through a file.
    deploy = _step("deploy")
    verify = _step("verify")
    report = _step("report")

    for step in (deploy, verify, report):
        mounts = {m["name"]: m["mountPath"] for m in step.get("volumeMounts", [])}
        assert mounts.get("workspace") == "/workspace", step["name"]
    assert "LOG=/workspace/verify.log" in verify["script"]
    assert 'os.environ["VERIFY_LOG"]' in report["script"]
    # Every check line goes through log(), which also appends to the file.
    assert verify["script"].count('log "CHECK|') >= 3
    # A plain wait would block on the tunnel supervisor until the step timeout.
    assert "\n        wait\n" not in verify["script"]

def test_every_step_binds_the_variables_it_uses():
    # set -u stops the step on an unbound variable. BOOT_TIMEOUT was missing.
    for step in _load(VERIFY_TASK)["spec"]["steps"]:
        script = step["script"]
        bound = {item["name"] for item in step.get("env", [])}
        for name in ("BOOT_TIMEOUT", "DV_TIMEOUT", "CNV_TIMEOUT", "GUEST_CPUS",
                     "GUEST_MEMORY", "GUEST_DISK_SIZE", "NAMESPACE",
                     "EXPECTED_ARCHITECTURE"):
            if "${%s" % name in script or "$%s" % name in script.replace("${", "\0"):
                assert name in bound, (step["name"], name)

def test_the_cluster_arch_must_match_the_requested_arch():
    # The guest boots the variant of the cluster arch. A cluster of another
    # arch would test another variant and still pass every guest check, so the
    # deploy step compares the node against the requested arch, before it
    # imports anything.
    params = {p["name"]: p for p in _load(VERIFY_TASK)["spec"]["params"]}
    # An empty value skips the check, so a caller without a coverage claim
    # still works.
    assert params["expected-architecture"]["default"] == ""

    deploy = _step("deploy")
    env = {item["name"]: item for item in deploy["env"]}
    assert env["EXPECTED_ARCHITECTURE"]["value"] == "$(params.expected-architecture)"

    script = deploy["script"]
    assert "nodeInfo.architecture" in script
    assert "s/x86_64/amd64/;s/aarch64/arm64/" in script
    assert "does not match the requested" in script
    assert "variant of the image" in script
    # An empty read must name its own cause, so a broken kubeconfig does not
    # look like a cluster of another arch.
    assert "cannot read the node architecture" in script
    # Fail before the import and the boot, so a wrong cluster costs no import.
    guard = script.index("does not match the requested")
    assert guard < script.index("Creating the VirtualMachine")
    assert guard < script.index("dataVolumeTemplates:")


def test_a_failed_step_still_reports():
    # Tekton skips the remaining steps after a failure, so the report step
    # would never write TEST_OUTPUT.
    steps = {step["name"]: step for step in _load(VERIFY_TASK)["spec"]["steps"]}
    assert steps["deploy"]["onError"] == "continue"
    assert steps["verify"]["onError"] == "continue"
    assert steps["report"].get("onError") is None

def test_the_verify_step_skips_a_guest_that_does_not_exist():
    script = _step("verify")["script"]
    assert "if [ ! -f /workspace/deployed ]" in script
    assert _step("deploy")["script"].count("touch /workspace/deployed") == 1

def test_the_registry_credentials_are_never_traced():
    script = _step("deploy")["script"]
    write = script.index('printf \'%s\' "${PULL_SECRET_JSON}"')
    assert "{ set +x; } 2>/dev/null" in script[:write]
    # Tracing must stay off, so no re-enable follows the write.
    assert "set -x" not in script[write:]

def test_the_masquerade_interface_forwards_the_ssh_port():
    # Masquerade needs a declared port, else nothing on the pod reaches sshd.
    vm = _step("deploy")["script"]
    assert "masquerade: {}" in vm
    assert "ports:" in vm
    assert "port: 22" in vm
    assert "protocol: TCP" in vm

def test_an_interrupted_check_list_is_a_failure():
    script = _step("report")["script"]
    assert 'raw.startswith("CHECK-END|")' in script
    assert 'names.append("incomplete")' in script
    assert 'log "CHECK-END|all|PASS|the check list finished"' in _step("verify")["script"]

def test_a_guest_call_never_reads_the_step_stdin():
    assert 'GUEST_SSH="ssh -n -i' in _step("verify")["script"]

def test_the_report_step_survives_a_missing_log():
    script = _step("report")["script"]
    # The log is absent when the deploy step fails. The step must still write
    # TEST_OUTPUT, so the read is guarded and the run reports one failure.
    assert 'os.environ["VERIFY_LOG"]' in script
    assert "except OSError:" in script
    assert 'guest_ip = "unknown"' in script
    assert "if passed + failed == 0:" in script

def test_the_guest_memory_is_a_kubernetes_quantity():
    # KubeVirt reads the guest memory from the domain, as a quantity.
    deploy = _step("deploy")["script"]
    verify_params = {p["name"]: p for p in _load(VERIFY_TASK)["spec"]["params"]}
    assert verify_params["guest-memory"]["default"] == "8Gi"
    assert "memory: ${GUEST_MEMORY}" in deploy

def test_the_disk_size_covers_the_raw_conversion():
    # CDI converts the 20 GiB qcow2 to raw, so the PVC must be larger.
    verify_params = {p["name"]: p for p in _load(VERIFY_TASK)["spec"]["params"]}
    assert verify_params["guest-disk-size"]["default"] == "25Gi"
    assert "storage: ${GUEST_DISK_SIZE}" in _step("deploy")["script"]

def test_checks_cover_the_golden_image_contract():
    script = _step("verify")["script"]
    for check in (
        "image-arch",
        "os-release",
        "system-state",
        "cloud-init",
        "guest-agent",
        "openshell-rpms",
        "saw-install-disabled",
        "saw-apply-disabled",
        "trust-root",
        "registry-template",
        "podman",
        "python3",
        "pip",
        "bootc-deployment",
        "root-size",
        "no-docker",
    ):
        assert f"rcheck {check} " in script, check

def test_checks_the_artifact_label():
    script = _step("verify")["script"]
    assert "io.openshell.saw.bootc-version" in script
    assert "CHECK|artifact-label|PASS|" in script
    assert "CHECK|artifact-label|FAIL|" in script

def test_the_guest_arch_matches_the_node_arch():
    # The image is a manifest list with one variant per arch. The guest must run
    # the variant of the node, so an arm64 run proves the arm64 qcow2.
    script = _step("verify")["script"]
    assert 'arch=$(kubectl get nodes -o jsonpath=' in script
    assert "rcheck image-arch " in script
    assert "s/x86_64/amd64/;s/aarch64/arm64/" in script
