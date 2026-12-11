# SAW golden image integration test on AWS — cluster secrets

`pipelines/saw-golden-image-its-aws.yaml` is the cloud scenario of the golden
image. It runs the contract check on AWS, and it covers both variants of the
multi-arch manifest list: one run with `architecture: x86_64`, one run with
`architecture: aarch64`. PMT renders the `IntegrationTestScenario` from the
product management configs into the Konflux GitOps repository, ArgoCD applies
it, and the integration service starts the PipelineRun.

The PipelineRun reads three secrets from the tenant namespace. The tenant
supplies the secrets. This repository never holds a secret value.

## Required secrets

| Secret | Read by | Keys | Required | `ai-incubator-tenant` on 2026-11-26 |
| --- | --- | --- | --- | --- |
| `aws-ai-incubator` | `create-snc-cluster`, `delete-snc-cluster` | `access-key`, `secret-key`, `region`, `bucket` | yes | vault backed, merge request `konflux-release-data!25563` open |
| `ocp-snc-credentials` | `create-snc-cluster` | `pull-secret` | yes | vault backed, merge request `konflux-release-data!25563` open |
| `components-namespace-pull` | `verify-saw-disk-image` | `.dockerconfigjson` | yes | present |

The vault record of this tenant holds the four keys, and it names the secret in
its `konflux_secret_name` field. `ai-tenant` and `rhel-ai-tenant` read the older
record `apps/ai-aipcc-cicd/aws-konflux-tests`; this scenario reads the record of
its own account:

| Secret | Vault record |
| --- | --- |
| `aws-ai-incubator` | `apps/ai-aipcc-cicd/service/release-pipeline/ai-incubator/cloud-providers/aws` |
| `ocp-snc-credentials` | `apps/ai-aipcc-cicd/service/release-pipeline/ai-incubator/ocp/pullsecret` |

The record maps its secret keys to vault properties. A change to a vault value
reaches the cluster on the next refresh, one hour at most. The ExternalSecret
owns its Secret, so a `kubectl create secret` of the same name is overwritten at
the next refresh. Put a new value in vault, never in the cluster.

Name the first two secrets in the pipeline params `aws-credentials-secret` and
`ocp-snc-credentials-secret` when the defaults do not fit. Name the third in the
task param `pull-secret-name`.

`ocp-snc-credentials` counts as required. mapt marks the volume optional, so
the pod starts, but the create step then exits with
`secret-ocp-snc-credentials must provide the key pull-secret`.

## Create the secrets

`aws-ai-incubator` needs no command in a tenant that maps the vault record.
The manual form below applies only to a cluster with no ExternalSecret:

```bash
kubectl create secret generic aws-ai-incubator -n ai-incubator-tenant \
  --from-literal=access-key=<access key id> \
  --from-literal=secret-key=<secret access key> \
  --from-literal=region=<region> \
  --from-literal=bucket=<bucket>
```

`ocp-snc-credentials` holds the pull secret of the SNC installation. Its
ExternalSecret reads the record `ocp/pullsecret` and copies the whole
dockerconfigjson into the key `pull-secret`. mapt mounts the key at
`/opt/ocp-snc-secret/pull-secret` and passes that path to the installer.

Its manual form:

```bash
export KUBECONFIG=~/.config/kube/config
kubectl create secret generic ocp-snc-credentials -n ai-incubator-tenant \
  --from-file=pull-secret=<path to the pull secret file>
```

`global-pull-secret` is not a substitute for `ocp-snc-credentials`. That secret
holds only the `registry.redhat.io` auth entry. An OpenShift install needs the
full pull secret from console.redhat.com.

## Not required for this scenario

- `ibmcloud-ai-incubator` — the scenario runs on AWS only.
- `rhel-ai-activation-key`, `snyk-secret` — the build pipelines use them.

## Secrets the run creates

| Secret | Owner | Note |
| --- | --- | --- |
| `mapt-aws-ocp-snc-<random>` | `create-snc-cluster` | The name is the task result `cluster-access-secret`. Holds `host`, `username`, `id_rsa`, `kubeadmin_pass`, `kubeconfig`. |
| `saw-pull-secret` | `verify-saw-disk-image` | Built from the `PULL_SECRET_JSON` environment variable. CDI reads an opaque secret with the keys `accessKeyId` and `secretKey`, so the task takes the user and the password of the image registry from the pull secret. A dockerconfigjson secret fails the import with `couldn't find key accessKeyId in Secret`. The lookup takes the longest `auths` key that prefixes the image reference, so a repository-scoped entry, as in a Konflux namespace pull secret, also works. A public image takes no secret. |

The service account `its-pipeline-saw-disk-image-container` belongs to the
component. The integration service creates it. It must allow `create` on
Secrets, because both tasks make a secret. It needs no secret of its own.

## Check the secrets

```bash
kubectl get secret aws-ai-incubator ocp-snc-credentials \
  components-namespace-pull -n ai-incubator-tenant
```

## Other prerequisites

| Item | Value |
| --- | --- |
| AMI | The mapt account publishes the SNC AMI with cloud-importer `openshift-local aws`. mapt reads the AMI `openshift-local-<ocp-version>-<arch>`, so `ocp-version` names a bundle version, for example `4.22.14`. It names no catalog image. A missing AMI stops the create with `AMI openshift-local-<ocp-version>-<arch> could not be found in region: <region>`. `5.0.0` is the newest stable bundle. `4.22.14` is the bundle before it. `5.0.0-rc.1` is a pre-release. The default reads `5.0.0`, because the SNC host stayed up on that bundle with mapt `v0.14.8`. List the bundles with `aws ec2 describe-images --owners 391597328979 --filters Name=name,Values='openshift-local-*'`. |
| Architecture | One of `x86_64` or `aarch64`. The param sets the arch of the cluster and of the guest, so one run covers one variant of the image. mapt reads the AMI `openshift-local-<ocp-version>-x86_64` or `-arm64`, so the account must publish the arm64 AMI before an arm64 run. The `x86_64` default keeps the previous behaviour. The verify task reads the same param and stops with `the cluster architecture <node arch> does not match the requested <arch>` when the cluster of another arch reaches it, so a run never claims a variant that it did not boot. |
| Region | The region of the `aws-ai-incubator` secret. It must offer a bare metal type that matches the architecture. |
| Compute | The `virtualization` profile requests nested virtualization, so mapt selects a bare metal type. With that request mapt filters on the architecture and on the bare metal flag only, so the task defaults `cpus` and `memory` do not narrow the choice. Set `snc-instance-types` to pin the type and the price. mapt takes that list as it is, so name a bare metal type of the same arch: `m5.metal` or `c7i.metal-24xl` on x86_64, `c7g.metal`, `m7g.metal` or `r7g.metal` on aarch64. A virtual type exposes no `/dev/kvm`, and the verify task then stops. |
| Spot | The param `spot` defaults to `true`. AWS offers spot capacity for bare metal types, so a spot metal instance costs less than an on-demand one. mapt selects the region and the zone with the cheapest chance and holds that choice in its spot stack, so the create and the destroy read the same choice. A spot run can stop when AWS reclaims the capacity. Set `spot: "false"` in the scenario to hold an on-demand instance. |
| Spot tolerance | The param `spot-eviction-tolerance` defaults to `medium`. mapt reads the AWS placement score of each zone and keeps the zones with a score at or above the level. It maps the level to a minimum score: `lowest` 7, `low` 5, `medium` 3, `high` 2, `highest` 1. mapt stops with `no placement scores above minimum threshold found across regions` when no zone reaches the threshold. The value applies only when `spot` is `true`. The arm64 run failed on `lowest` with `c7g.metal`: AWS scored no zone at 7 or more for that type, in 3 s. Use `medium` or a wider type list. A lower score can cost the instance: see the spot stop in Limits. |
| mapt task | `tkn/infra-aws-ocp-snc.yaml` at the tag `v0.14.8`. That tag holds the `arch` param, the `nested-virt` flag, the `spot` param and the profile list, and the SNC fix that stops the `virtualization` profile from returning a cluster that reboots (mapt#1004). The create and the destroy read the same revision, so a change on `main` cannot give the destroy a task that no longer matches the state the create wrote. |
| Tags | The `pipeline-run-url` tag holds the PipelineRun name. The run name identifies the run on the provider console, and it carries no character that the provider can reject. |

## Limits

AWS supplies the KVM device on bare metal instances only. The
`virtualization` profile requests nested virtualization, so mapt selects a bare
metal instance. These points follow from that choice:

- A bare metal instance costs more than a virtual instance. Check the price of
  the type before the run. The `finally` task destroys the cluster.
- The default `snc-disk-size` is 1000 GB, the mapt default. The root volume must
  hold the SNC installation and the guest disk.
- A spot instance can stop before the scenario ends. AWS reclaims spot capacity
  with a two-minute notice, and the SNC install and the guest boot take longer
  than that notice. The `finally` task destroys the cluster on either case.
  Read the failure message: a stopped instance reports a lost connection, not a
  bad artifact.
- Create takes about 45 minutes, plus the installation of OpenShift
  Virtualization.

The verify task stops when no node exposes `devices.kubevirt.io/kvm`. It holds
that check as a guard, not as an expected result.

## Run the aarch64 variant

Set the param and pin a metal type of that arch:

```bash
params:
  - name: architecture
    value: aarch64
  - name: snc-instance-types
    value: c7g.metal,m7g.metal,r7g.metal
```

The list holds three arm64 metal types. The runner selects the spot choice
from this list, so the price stays in the range of the arm64 general purpose
metal types and the run does not move to a larger type. One type alone gives
mapt one chance per zone. The arm64 run of 2026-12-11 failed on that, with the
single type `c7g.metal` and the default tolerance `lowest`.

Check these points before the first arm64 run. The pipeline reports the cause
when one of them fails:

- The account publishes `openshift-local-<ocp-version>-arm64`. mapt stops with
  `AMI openshift-local-5.0.0-arm64 could not be found in region` when it does
  not.
- The region offers the named arm64 metal type. mapt stops when it finds no
  type.
- The cluster node exposes `devices.kubevirt.io/kvm`. The Installing chapter of the
  OpenShift Virtualization documentation lists bare metal clusters on arm64.
  KubeVirt boots an arm64 guest with UEFI and the machine type `virt`, and both
  are its defaults, so the VirtualMachine of the verify task needs no change
  (KubeVirt user guide, "Virtual Machines on Arm64"). The verify task stops with
  a message when the node exposes no KVM device.
- AWS offers spot capacity for the arm64 metal type of the region. The spot
  choice stops with `no spot option found` when it does not.
