---
name: performing-docker-bench-security-assessment
description: >-
  Runs Docker Bench for Security, the open-source CIS Docker Benchmark audit script, across
  host configuration, daemon settings, images, and runtime configuration, then interprets
  pass/fail/warn output and remediates the common failures. Use when auditing Docker hosts for
  CIS compliance, scheduling recurring container assessments, or validating runtime hardening
  controls after a change. Keywords: docker-bench-security, CIS Docker Benchmark, audit
  script, pass fail warn, host configuration, remediation. Do not use for applying the daemon
  hardening itself - use hardening-docker-daemon-configuration.
domain: cybersecurity
subdomain: container-security
tags:
- containers
- docker
- security
- CIS-benchmark
- assessment
version: '1.0'
author: mahipal
license: Apache-2.0
nist_csf:
- PR.PS-01
- PR.IR-01
- ID.AM-08
- DE.CM-01
mitre_attack:
- T1610
- T1611
- T1609
- T1525
---
# Performing Docker Bench Security Assessment

> **Note from risks.dev:** We changed this guide on December 26, 2026: corrected a fix that overwrote Docker's settings file and then stopped Docker from starting, counts that could never find a problem, an outdated Docker Bench image, the JSON output, the check numbers, and a schedule that didn't run.

## Overview

Docker Bench for Security is an open-source script that checks dozens of common best practices around deploying Docker containers in production. Based on the CIS Docker Benchmark, it audits host configuration, Docker daemon settings, container images, runtime configurations, and security operations to generate a report with pass, warn, info and note results.


## When to Use

- When conducting security assessments that involve performing docker bench security assessment
- When following incident response procedures for related security events
- When performing scheduled security testing or auditing activities
- When validating security controls through hands-on testing

## Prerequisites

- Docker Engine installed and running
- Root or sudo access on Docker host
- Git, to get Docker Bench Security
- `jq`, to change Docker's settings file safely

## Workflow

### Step 1: Run Docker Bench Security

```bash
# Build the image yourself, because the one on Docker Hub is out of date
git clone https://github.com/docker/docker-bench-security.git
docker build --no-cache -t docker-bench-security docker-bench-security

# Run it. The results also go to bench-results/bench.log, and as JSON to bench.log.json
mkdir -p bench-results
docker run --rm --net host --pid host --userns host --cap-add audit_control \
  -v /etc:/etc:ro \
  -v /usr/bin/containerd:/usr/bin/containerd:ro \
  -v /usr/bin/runc:/usr/bin/runc:ro \
  -v /usr/lib/systemd:/usr/lib/systemd:ro \
  -v /var/lib:/var/lib:ro \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -v "$PWD/bench-results:/results" \
  --label docker_bench_security \
  docker-bench-security -b -l /results/bench.log

# Run specific sections only
docker run --rm --net host --pid host --userns host \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  --label docker_bench_security \
  docker-bench-security -b -c container_images,container_runtime
```

### Step 2: Interpret Results

`WARN` is a failed check. `NOTE` and `INFO` need a person to look at them. There is no `FAIL`. The numbers follow CIS Docker Benchmark 1.6.0, and newer versions number some checks differently.

```
[INFO] 1 - Host Configuration
[PASS] 1.1.1 - Ensure a separate partition for containers has been created (Automated)
[INFO] 1.1.2 - Ensure only trusted users are allowed to control Docker daemon (Automated)
[WARN] 1.1.3 - Ensure auditing is configured for the Docker daemon (Automated)

[INFO] 2 - Docker daemon configuration
[NOTE] 2.1 - Run the Docker daemon as a non-root user, if possible (Manual)
[WARN] 2.2 - Ensure network traffic is restricted between containers on the default bridge (Scored)
```

### Step 3: Remediate Common Failures

```bash
# Fix 2.2 and 2.14: Restrict traffic between containers, and stop them from acquiring new privileges.
# This adds both settings to Docker's settings file and keeps the ones that are there
[ -f /etc/docker/daemon.json ] || echo '{}' | sudo tee /etc/docker/daemon.json
sudo cp /etc/docker/daemon.json /etc/docker/daemon.json.bak
jq '. + {"icc": false, "no-new-privileges": true}' /etc/docker/daemon.json > daemon.json.new
sudo dockerd --validate --config-file daemon.json.new && sudo cp daemon.json.new /etc/docker/daemon.json

# Fix 5.4: Restrict Linux kernel capabilities
# Use --cap-drop ALL in docker run commands, and add back only what the app needs

# Fix 5.13: Mount container's root filesystem as read only
# Use --read-only flag in docker run commands

# Restart Docker daemon after configuration changes. This stops your containers, unless live restore is on
sudo systemctl restart docker
```

### Step 4: Automate Scheduled Assessments

```bash
sudo mkdir -p /var/log/docker-bench
sudo tee /usr/local/sbin/docker-bench.sh > /dev/null << 'EOF'
#!/bin/sh
docker run --rm --net host --pid host --userns host --cap-add audit_control \
  -v /etc:/etc:ro \
  -v /usr/bin/containerd:/usr/bin/containerd:ro \
  -v /usr/bin/runc:/usr/bin/runc:ro \
  -v /usr/lib/systemd:/usr/lib/systemd:ro \
  -v /var/lib:/var/lib:ro \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -v /var/log/docker-bench:/results \
  --label docker_bench_security \
  docker-bench-security -b -l "/results/bench-$(date +%Y%m%d).log" > /dev/null
EOF
sudo chmod 755 /usr/local/sbin/docker-bench.sh

# Run it every Monday at 6:00
echo '0 6 * * 1 root /usr/local/sbin/docker-bench.sh' | sudo tee /etc/cron.d/docker-bench
```

## Validation Commands

```bash
# Count the results by type
grep -oE '^\[[A-Z]+\]' bench-results/bench.log | sort | uniq -c

# List what still needs work
grep '^\[WARN\]' bench-results/bench.log

# After a fix, run one check again, such as 2.2
docker run --rm --net host --pid host --userns host \
  -v /etc:/etc:ro \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  --label docker_bench_security \
  docker-bench-security -b -c check_2_2
```

## References

- [Docker Bench Security](https://github.com/docker/docker-bench-security)
- [CIS Docker Benchmark](https://www.cisecurity.org/benchmark/docker)
- [Docker Security Best Practices](https://docs.docker.com/engine/security/)
