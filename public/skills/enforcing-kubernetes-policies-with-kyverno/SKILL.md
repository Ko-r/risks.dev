---
name: enforcing-kubernetes-policies-with-kyverno
description: 'Set up Kyverno 1.20 so a Kubernetes cluster refuses risky workloads: find old ClusterPolicy objects that no longer run, install it, turn on the Pod Security set, and add rules for approved registries, image digests, cluster-admin bindings, wildcard roles, signed images and default-deny networks. Covers testing rules in a pipeline, reading policy reports, narrow exceptions with an end date, and moving from audit to deny. Use when installing or upgrading Kyverno, replacing ClusterPolicy with ValidatingPolicy, or writing admission rules in CEL. Keywords: Kyverno, ValidatingPolicy, ClusterPolicy, CEL, admission control, PolicyException, policy as code. Do not use for Rego or Gatekeeper; use implementing-opa-gatekeeper-for-policy-enforcement.'
domain: cybersecurity
subdomain: container-security
tags:
- kyverno
- kubernetes
- admission-control
- policy-as-code
- cel
- pod-security
- supply-chain
version: '1.0'
author: Kyverno
license: Apache-2.0
source: https://github.com/kyverno/policies/tree/825e0e376350176a741a346699a35e54505a9c9e
mitre_attack:
- T1610
- T1611
- T1204.003
- T1098.006
nist_csf:
- PR.PS-01
- PR.PS-05
- PR.AA-05
- PR.IR-01
---
# Enforcing Kubernetes Policies with Kyverno

> **Note from risks.dev:** The six policies come from [Kyverno's policy library](https://github.com/kyverno/policies) (Apache License 2.0). We removed their descriptions, put in example names, let Kyverno extend the registry rule to Deployments by itself, added debug containers to the digest rule and system namespaces to the network rule, and made the wildcard rule work for roles that only name web addresses. The steps are ours, checked against Kyverno 1.20's documentation and source code on December 26, 2026. We ran the conditions of the four rules in step 4 in our own evaluator, not in Kyverno, and got the result Kyverno expects in 100 of 101 of its own test cases. The other is a ReplicationController, whose pods are checked instead. Every manifest fits Kyverno 1.20's resource definitions. We didn't run this in a cluster, and the signature rule isn't tested.

## When to Use

- You install Kyverno, or upgrade it to 1.20 or newer
- You replace `ClusterPolicy` objects with the newer types
- The cluster itself should refuse risky workloads, not only report them
- A pipeline should check manifests against the same rules as the cluster

If the Pod Security Standards are all you need, Kubernetes has them built in: see `implementing-pod-security-admission-controller`.

## Prerequisites

- Kubernetes 1.34 to 1.37, which Kyverno 1.20 is tested on, and cluster admin rights
- `kubectl`, Helm, `jq`, and Kyverno's command line tool in the same version as Kyverno in the cluster
- A test cluster. One wrong rule can stop every deployment

## Workflow

### Step 1: Check the version and look for old policies

```bash
helm list -A | grep -i kyverno
kubectl get clusterpolicies,policies,cleanuppolicies,clustercleanuppolicies -A
kubectl get policyexceptions.kyverno.io -A
```

Two things decide what you do next:

- **Old policy types.** If the last two commands list anything, your protection depends on types that Kyverno 1.20 no longer runs. (An error that the type doesn't exist is fine.) They stay in the cluster and do nothing. Helm stops the upgrade when it finds them. The setting `upgrade.acknowledgeLegacyPoliciesNotEnforced=true` only gets you past that stop, it doesn't bring the rules back. The plain YAML install doesn't stop at all. Version 1.19 runs old and new types, so replace the policies there first, with Kyverno's [migration guide](https://kyverno.io/docs/guides/migration-to-cel/), and upgrade after that.
- **Holes in Kyverno itself.** Version 1.19.2 closed 24 of them, nine critical, and with some of those, a person with admin rights in one namespace could take over the whole cluster. Don't run anything older than 1.19.2.

### Step 2: Install it

Chart 3.10.0 is Kyverno 1.20.0. Give it a namespace of its own.

```bash
helm repo add kyverno https://kyverno.github.io/kyverno/
helm repo update
helm install kyverno kyverno/kyverno --version 3.10.0 -n kyverno --create-namespace \
  --set admissionController.replicas=3 \
  --set backgroundController.replicas=2 \
  --set cleanupController.replicas=2 \
  --set reportsController.replicas=2
kubectl get pods -n kyverno
```

Several copies matter: if Kyverno doesn't answer, the cluster refuses whatever the rules cover.

By default Kyverno checks nothing in `kube-system`, `kube-public`, `kube-node-lease` and its own namespace. Whoever can create pods or role bindings there is outside every rule below, so keep that to a few people.

### Step 3: Turn on the Pod Security set

```bash
helm install kyverno-policies kyverno/kyverno-policies --version 3.10.0 -n kyverno \
  --set podSecurityStandard=baseline \
  --set validationFailureAction=Audit
kubectl get validatingpolicies
```

`baseline` refuses the ways out of a container: privileged mode, host namespaces, host folders and more. `restricted` adds more, such as running as a normal user. `Audit` only reports.

### Step 4: Add rules for what that set doesn't cover

Save each rule as its own file in a `policies/` folder. Put your own registries in the first one and keep the `/` at the end: without it, `registry.example.com.attacker.net` would pass too.

```yaml
apiVersion: policies.kyverno.io/v1
kind: ValidatingPolicy
metadata:
  name: restrict-image-registries
spec:
  validationActions: [Audit]
  matchConstraints:
    resourceRules:
    - apiGroups: [""]
      apiVersions: ["v1"]
      operations: ["CREATE", "UPDATE"]
      resources: ["pods", "pods/ephemeralcontainers"]
  variables:
  - name: allContainers
    expression: >-
      object.spec.containers + object.spec.?initContainers.orValue([]) +
      object.spec.?ephemeralContainers.orValue([])
  validations:
  - message: Use an image from an approved registry.
    expression: >-
      variables.allContainers.all(container,
        container.image in exceptions.allowedImages ||
        container.image.startsWith('registry.example.com/') ||
        container.image.startsWith('ghcr.io/example-org/'))
```

A tag can be moved to another image later. A digest (`image@sha256:...`) can't.

```yaml
apiVersion: policies.kyverno.io/v1
kind: ValidatingPolicy
metadata:
  name: require-image-checksum
spec:
  validationActions: [Audit]
  matchConstraints:
    resourceRules:
    - apiGroups: [""]
      apiVersions: ["v1"]
      operations: ["CREATE", "UPDATE"]
      resources: ["pods", "pods/ephemeralcontainers"]
  variables:
  - name: allContainers
    expression: >-
      object.spec.containers + object.spec.?initContainers.orValue([]) +
      object.spec.?ephemeralContainers.orValue([])
  validations:
  - message: Name the image by its digest, not by a tag.
    expression: >-
      variables.allContainers.all(container,
        container.image.contains('@') || container.image in exceptions.allowedImages)
```

Kyverno applies a rule that names only pods to Deployments, StatefulSets, DaemonSets, Jobs and CronJobs as well, so people see the problem on the object they wrote. It stops doing that when the rule has a second entry under `resourceRules`, or a label selector.

The other two look at access rights:

```yaml
apiVersion: policies.kyverno.io/v1
kind: ValidatingPolicy
metadata:
  name: restrict-binding-clusteradmin
spec:
  validationActions: [Audit]
  matchConstraints:
    resourceRules:
    - apiGroups: ["rbac.authorization.k8s.io"]
      apiVersions: ["v1"]
      operations: ["CREATE", "UPDATE"]
      resources: ["rolebindings", "clusterrolebindings"]
  validations:
  - message: Don't bind to cluster-admin. Use a role with only the rights needed.
    expression: >-
      object.roleRef.name != 'cluster-admin' ||
      'roleRef.name:cluster-admin' in exceptions.allowedValues
---
apiVersion: policies.kyverno.io/v1
kind: ValidatingPolicy
metadata:
  name: restrict-wildcard-verbs
spec:
  validationActions: [Audit]
  matchConstraints:
    resourceRules:
    - apiGroups: ["rbac.authorization.k8s.io"]
      apiVersions: ["v1"]
      operations: ["CREATE", "UPDATE"]
      resources: ["roles", "clusterroles"]
  validations:
  - message: List the verbs. A wildcard ('*') is not allowed.
    expression: >-
      object.?rules.orValue(null) == null || !object.rules.exists(rule,
        '*' in rule.verbs && rule.?resources.orValue(['']).exists(resource,
          !((resource + ':*') in exceptions.allowedValues)))
```

### Step 5: Test before the cluster sees them

`pods.yaml`, one pod that should pass and one that shouldn't:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: good
spec:
  containers:
  - name: app
    image: registry.example.com/app:1.4
---
apiVersion: v1
kind: Pod
metadata:
  name: bad
spec:
  containers:
  - name: app
    image: nginx
```

`kyverno-test.yaml`, next to it in `tests/`:

```yaml
apiVersion: cli.kyverno.io/v1alpha1
kind: Test
metadata:
  name: restrict-image-registries
policies:
- ../policies/restrict-image-registries.yaml
resources:
- pods.yaml
results:
- policy: restrict-image-registries
  isValidatingPolicy: true
  kind: Pod
  resources: [good]
  result: pass
- policy: restrict-image-registries
  isValidatingPolicy: true
  kind: Pod
  resources: [bad]
  result: fail
```

```bash
kyverno test tests/
kyverno apply policies/ -r manifests/
kubectl apply -f policies/
```

Run the first two in the pipeline of every repository that holds manifests. `kyverno apply` fails when a manifest breaks a rule, even while that rule is on `Audit`. Add `--audit-warn` if it should only warn.

### Step 6: Read the reports

Kyverno also checks what's already running, every hour by default.

```bash
# Which rules fail how often
kubectl get policyreport,clusterpolicyreport -A -o json |
  jq -r '.items[].results[]? | select(.result == "fail" or .result == "error") | "\(.policy) \(.result)"' |
  sort | uniq -c | sort -rn

# What to fix
kubectl get policyreport,clusterpolicyreport -A -o json |
  jq -r '.items[] | .scope as $s | .results[]? | select(.result == "fail") | [.policy, $s.namespace // "-", $s.kind, $s.name, .message] | @tsv'
```

- `fail`: fix it, or decide on an exception. `error`: the rule couldn't be worked out for this object, so look at the rule.
- Fix the Deployment, not its pods.
- Kubernetes' own roles `cluster-admin` and `system:kubelet-api-admin` and its own binding `cluster-admin` show up in every cluster.
- Reports show how things are now. When something is deleted, its report goes too. Refused requests aren't in them; look for those in the Kubernetes events.

### Step 7: Make exceptions narrow

Exceptions are off until you turn them on. Keep them in one namespace that only the platform or security team can write to:

```bash
kubectl create namespace policy-exceptions
helm upgrade kyverno kyverno/kyverno --version 3.10.0 -n kyverno --reuse-values \
  --set features.policyExceptions.enabled=true \
  --set features.policyExceptions.namespace=policy-exceptions
```

Don't set the namespace to `*`. Kyverno adds the right to create exceptions to Kubernetes' built-in `admin` role, so everyone who is admin of one namespace could then switch a rule off for the whole cluster.

```yaml
apiVersion: policies.kyverno.io/v1
kind: PolicyException
metadata:
  name: billing-agent-image
  namespace: policy-exceptions
spec:
  policyRefs:
  - name: restrict-image-registries
    kind: ValidatingPolicy
  images:
  - docker.io/example/billing-agent:2.4.1
  matchConditions:
  - name: billing-only
    expression: "object.metadata.namespace == 'billing'"
  expiresAt: "2027-03-31T00:00:00Z"
  properties:
    reason: Vendor image, will move to our registry
    ticket: SEC-1234
    approved-by: platform-security
---
apiVersion: policies.kyverno.io/v1
kind: PolicyException
metadata:
  name: built-in-admin-binding
  namespace: policy-exceptions
spec:
  policyRefs:
  - name: restrict-binding-clusteradmin
    kind: ValidatingPolicy
  allowedValues:
  - roleRef.name:cluster-admin
  matchConditions:
  - name: only-the-built-in-one
    expression: "object.kind == 'ClusterRoleBinding' && object.metadata.name == 'cluster-admin'"
```

- **Always list `images` or `allowedValues`.** With neither, the whole rule is off for everything that matches. With no `matchConditions` either, it's off for the whole cluster.
- Write the full image name. These rules compare it letter by letter, so `*` doesn't work as a wildcard.
- For `restrict-wildcard-verbs`, the value is the resource and `:*`, such as `configmaps:*`.
- `expiresAt` ends the exception by itself, so nobody has to remember it.
- Match on the namespace, not on a pod's name: a Deployment gives its pods new names every time.
- The second exception is for Kubernetes itself, which repairs that binding when the API server starts. Set an alert for changes to it.

### Step 8: Block, one rule at a time

When a rule has had no unexplained `fail` or `error` for a week or two:

1. Change `validationActions: [Audit]` to `[Warn, Audit]`. People now see the message when they deploy, and nothing is refused yet.
2. After a few days, change it to `[Deny]`.
3. For the set from step 3, run `helm upgrade kyverno-policies kyverno/kyverno-policies --version 3.10.0 -n kyverno --reuse-values --set validationFailureActionByPolicy.disallow-privileged-containers=Enforce`.
4. Check that it works. This creates nothing and must be refused: `kubectl run should-fail --image=nginx --dry-run=server`

`Deny` stops new and changed objects. It doesn't remove what's already running.

### Step 9: Only run images your pipeline signed

```yaml
apiVersion: policies.kyverno.io/v1
kind: ImageValidatingPolicy
metadata:
  name: verify-cosign-keyless
spec:
  validationActions: [Audit]
  failurePolicy: Ignore
  webhookConfiguration:
    timeoutSeconds: 30
  matchConstraints:
    resourceRules:
    - apiGroups: [""]
      apiVersions: ["v1"]
      operations: ["CREATE", "UPDATE"]
      resources: ["pods"]
  matchImageReferences:
  - glob: ghcr.io/example-org/*
  validationConfigurations:
    mutateDigest: true
    verifyDigest: false
    required: true
  attestors:
  - name: github
    cosign:
      keyless:
        identities:
        - issuer: https://token.actions.githubusercontent.com
          subject: https://github.com/example-org/app/.github/workflows/release.yml@refs/heads/main
      ctlog:
        url: https://rekor.sigstore.dev
  variables:
  - name: allImages
    expression: >-
      images.?containers.orValue([]) + images.?initContainers.orValue([]) +
      images.?ephemeralContainers.orValue([])
  validations:
  - message: The image must be signed by our release workflow.
    expression: >-
      variables.allImages.map(image, verifyImageSignatures(image, [attestors.github])).all(count, count > 0)
```

- Put in your own organization, repository, workflow and branch, and name them exactly. A pattern such as `https://github.com/example-org/.*` accepts every workflow in every repository of the organization.
- Images that don't match `glob` aren't checked, so use this together with the registry rule.
- For a private registry, list the login under `spec.credentials.secrets`. The secret must be in Kyverno's namespace. Kyverno doesn't use the pod's `imagePullSecrets`.
- Before you block, set `validationActions: [Deny]` and `failurePolicy: Fail`. With `Ignore`, an image gets in when the check itself breaks.

Signing is covered in `implementing-image-provenance-verification-with-cosign`.

### Step 10: Start new namespaces closed

This gives each new namespace a rule that blocks all traffic until the team allows what it needs:

```yaml
apiVersion: policies.kyverno.io/v1
kind: GeneratingPolicy
metadata:
  name: add-networkpolicy
spec:
  evaluation:
    synchronize:
      enabled: true
  matchConstraints:
    resourceRules:
    - apiGroups: [""]
      apiVersions: ["v1"]
      operations: ["CREATE", "UPDATE"]
      resources: ["namespaces"]
  matchConditions:
  - name: not-a-system-namespace
    expression: "!(object.metadata.name in ['kube-system', 'kube-public', 'kube-node-lease', 'kyverno'])"
  variables:
  - name: targetNs
    expression: "object.metadata.name"
  - name: downstream
    expression: >-
      [
        {
          "kind": dyn("NetworkPolicy"),
          "apiVersion": dyn("networking.k8s.io/v1"),
          "metadata": dyn({"name": "default-deny"}),
          "spec": dyn({
            "podSelector": dyn({}),
            "policyTypes": dyn(["Ingress", "Egress"])
          })
        }
      ]
  generate:
  - expression: generator.Apply(variables.targetNs, variables.downstream)
```

- It only works if the cluster's network plugin enforces NetworkPolicy.
- It blocks name lookups too, so every team needs a rule that allows DNS. `implementing-network-policies-for-kubernetes` has one.
- An existing namespace gets the rule as soon as someone changes it, for example its labels, and loses its traffic at that moment. Write the allow rules first.
- With `synchronize` on, deleting this policy also deletes the network rules it made.

### Step 11: Protect Kyverno itself

- Watch the audit log for changes to `validatingpolicies`, `policyexceptions`, the `kyverno` namespace, and webhook configurations whose names start with `kyverno-`. Kubernetes doesn't send webhook configurations to Kyverno, so no Kyverno rule can protect those. See `analyzing-kubernetes-audit-logs`.
- Limit who can reach Kyverno's port over the network, with the sample rules in its [security page](https://kyverno.io/docs/guides/security/).
- Practice the emergency exit. If Kyverno is down and the cluster refuses everything, delete `kyverno-resource-validating-webhook-cfg` (a `validatingwebhookconfiguration`) and `kyverno-resource-mutating-webhook-cfg` (a `mutatingwebhookconfiguration`). Kyverno makes them again when it's back. Until then no rule is enforced.
- A release gets fixes for about three months. Plan the upgrades.

## What to Watch For

- `restrict-binding-clusteradmin` only knows the name `cluster-admin`. A role with the same rights and another name gets past it. `restrict-wildcard-verbs` catches such a role when it uses `*`, not when it lists every verb. Look for `escalate`, `bind` and `impersonate` yourself, or use `auditing-kubernetes-cluster-rbac`.
- `restrict-wildcard-verbs` doesn't look at `*` under `resources` or `apiGroups`.
- An image without a registry, such as `nginx`, comes from Docker Hub. The registry rule refuses it on purpose.
- Kyverno's reports don't use the webhook's namespace filter, so they can list objects in `kube-system` that it would never have stopped.

## Verification

- [ ] `kubectl get clusterpolicies,policies -A` finds no old policies, or you know what replaces each one
- [ ] `kubectl get validatingpolicies,imagevalidatingpolicies` shows `true` under READY for every policy
- [ ] `kyverno test tests/` passes in the pipeline
- [ ] The test pod from step 8 is refused with your message
- [ ] Every exception has a reason, an owner and an end date, and lists `images` or `allowedValues`
- [ ] Only the people you expect can write to `policy-exceptions` and `kyverno`

## References

- [Kyverno's policy library](https://github.com/kyverno/policies/tree/825e0e376350176a741a346699a35e54505a9c9e)
- [Upgrading Kyverno](https://kyverno.io/docs/installation/upgrading/)
- [Kyverno 1.19.2 release notes](https://github.com/kyverno/kyverno/releases/tag/v1.19.2) and its [security advisories](https://github.com/kyverno/kyverno/security/advisories)
- [ValidatingPolicy](https://kyverno.io/docs/policy-types/validating-policy/), [ImageValidatingPolicy](https://kyverno.io/docs/policy-types/image-validating-policy/) and [GeneratingPolicy](https://kyverno.io/docs/policy-types/generating-policy/)
- [Policy exceptions](https://kyverno.io/docs/guides/exceptions/) and [policy reports](https://kyverno.io/docs/guides/reports/)
- [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
