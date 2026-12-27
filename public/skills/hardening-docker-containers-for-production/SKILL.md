---
name: hardening-docker-containers-for-production
description: >-
  Hardens Dockerfiles, images, and per-container runtime settings against the CIS Docker
  Benchmark v1.8.0: non-root users, dropped capabilities, read-only root filesystem, seccomp
  and AppArmor profiles, and minimal multi-stage builds, validated with docker-bench-security,
  Hadolint, and Dockle. Use when preparing a container or Dockerfile for production, or
  auditing images and runtime flags against CIS Docker controls. Keywords: Dockerfile, USER,
  --cap-drop, read-only rootfs, seccomp, AppArmor, multi-stage, Hadolint, Dockle. Do not use
  for the Docker daemon's own configuration - use hardening-docker-daemon-configuration.
domain: cybersecurity
subdomain: container-security
tags:
- containers
- docker
- security
- hardening
- CIS-benchmark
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
- T1068
---
# Hardening Docker Containers for Production

> **Note from risks.dev:** We changed this guide on December 26, 2026: corrected the example Dockerfile and health check so the container can start; corrected daemon settings that stop Docker from starting, because they name files that nothing creates; moved the example to a base image that still gets updates; replaced an outdated Docker Bench image; and matched the control numbers to benchmark 1.8.0; replaced Docker Content Trust, which has been shut down, with Cosign.

## Overview

Hardening Docker containers for production involves applying security best practices aligned with CIS Docker Benchmark v1.8.0 to minimize attack surface, prevent privilege escalation, and enforce least-privilege principles across Docker daemon, images, containers, and runtime configurations.


## When to Use

- When deploying or configuring hardening docker containers for production capabilities in your environment
- When establishing security controls aligned to compliance requirements
- When building or improving security architecture for this domain
- When conducting security assessments that require this implementation

## Prerequisites

- Docker Engine 24.0+ installed
- Docker Compose v2
- Linux host with kernel 5.10+
- Root or sudo access on Docker host
- docker-bench-security tool
- Hadolint for Dockerfile linting
- Dockle for image linting

## Core Concepts

### CIS Docker Benchmark Sections

1. **Host Configuration** - Audit Docker daemon files, restrict access to /var/run/docker.sock
2. **Docker Daemon Configuration** - Enable TLS, restrict inter-container communication, configure logging
3. **Docker Daemon Configuration Files** - Set ownership and permissions on daemon.json
4. **Container Images and Build File** - Use trusted base images, scan for vulnerabilities, multi-stage builds
5. **Container Runtime** - Drop capabilities, read-only rootfs, restrict syscalls
6. **Docker Security Operations** - Monitor, audit, and rotate credentials

### Key Hardening Principles

- **Least Privilege**: Run containers as non-root, drop all capabilities except required
- **Immutability**: Use read-only root filesystem, tmpfs for writable directories
- **Minimalism**: Use distroless or Alpine base images, multi-stage builds
- **Isolation**: Apply seccomp profiles, AppArmor/SELinux, namespace restrictions
- **Auditability**: Sign images, log all container activity

## Workflow

### Step 1: Harden the Dockerfile

```dockerfile
# Use specific digest for reproducibility
# Python must match the final image: Debian 13 distroless has 3.13
FROM python:3.13-slim-trixie@sha256:abc123... AS builder

WORKDIR /app
COPY requirements.txt .
# Install where the non-root user can read the packages
RUN pip install --no-cache-dir --target /app/deps -r requirements.txt
COPY app.py .

# Production stage - minimal image
FROM gcr.io/distroless/python3-debian13

# Copy only necessary artifacts
COPY --from=builder /app /app

WORKDIR /app
ENV PYTHONPATH=/app/deps

# Run as a non-root user
USER 65534:65534

# Link the image to its source code
LABEL org.opencontainers.image.source="https://github.com/org/app"

# Distroless images have no shell or curl, so check health with Python
HEALTHCHECK --interval=30s --timeout=10s --retries=3 CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://localhost:8080/health', timeout=5)"]

ENTRYPOINT ["python3", "app.py"]
```

### Step 2: Harden Docker Daemon Configuration

The five `tls` lines protect a daemon that listens on a network address. Docker won't start with them until those certificate files exist, so [make them first](https://docs.docker.com/engine/security/protect-access/), or leave the lines out if you only use the local socket. You don't need a setting for seccomp: Docker uses its own default profile unless you turn it off.

```json
{
  "icc": false,
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  },
  "live-restore": true,
  "userland-proxy": false,
  "no-new-privileges": true,
  "default-ulimits": {
    "nofile": {
      "Name": "nofile",
      "Hard": 64000,
      "Soft": 64000
    },
    "nproc": {
      "Name": "nproc",
      "Hard": 1024,
      "Soft": 1024
    }
  },
  "tls": true,
  "tlscacert": "/etc/docker/tls/ca.pem",
  "tlscert": "/etc/docker/tls/server-cert.pem",
  "tlskey": "/etc/docker/tls/server-key.pem",
  "tlsverify": true
}
```

### Step 3: Harden Container Runtime

```bash
docker network create custom-bridge

docker run -d \
  --name production-app \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=100m \
  --tmpfs /var/run:rw,noexec,nosuid,size=10m \
  --cap-drop ALL \
  --cap-add NET_BIND_SERVICE \
  --security-opt no-new-privileges:true \
  --security-opt apparmor=docker-default \
  --pids-limit 100 \
  --memory 512m \
  --memory-swap 512m \
  --cpus 1.0 \
  --user 65534:65534 \
  --network custom-bridge \
  --restart on-failure:3 \
  myapp:latest
```

### Step 4: Sign Images

Docker has retired Content Trust: its signing service for Docker Hub closed on December 8, 2026, and current Docker versions have no `docker trust` command. They also ignore `DOCKER_CONTENT_TRUST=1`, so that setting no longer protects you. Sign images with [Cosign](https://docs.sigstore.dev/cosign/signing/overview/) instead, and check the signature before you run one:

```bash
# Make a key pair once, and keep cosign.key secret
cosign generate-key-pair

# Sign an image by its digest
cosign sign --key cosign.key myregistry.com/myapp@sha256:DIGEST

# Check the signature before you run the image
cosign verify --key cosign.pub myregistry.com/myapp@sha256:DIGEST
```

### Step 5: Configure Host-Level Auditing

```bash
# Add audit rules for Docker files and directories
cat >> /etc/audit/rules.d/docker.rules << 'EOF'
-w /usr/bin/docker -k docker
-w /usr/bin/dockerd -k docker
-w /var/lib/docker -k docker
-w /etc/docker -k docker
-w /lib/systemd/system/docker.service -k docker
-w /lib/systemd/system/docker.socket -k docker
-w /etc/default/docker -k docker
-w /etc/docker/daemon.json -k docker
-w /usr/bin/containerd -k docker
-w /usr/bin/runc -k docker
EOF

systemctl restart auditd
```

## Validation Commands

```bash
# Run Docker Bench Security. Build it yourself, because the image on Docker Hub is out of date
git clone https://github.com/docker/docker-bench-security.git
docker build --no-cache -t docker-bench-security docker-bench-security
docker run --rm --net host --pid host \
  --userns host --cap-add audit_control \
  -v /etc:/etc:ro \
  -v /usr/bin/containerd:/usr/bin/containerd:ro \
  -v /usr/bin/runc:/usr/bin/runc:ro \
  -v /usr/lib/systemd:/usr/lib/systemd:ro \
  -v /var/lib:/var/lib:ro \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  --label docker_bench_security \
  docker-bench-security

# Lint Dockerfile
hadolint Dockerfile

# Lint built image
dockle myapp:latest

# Verify no containers running as root (an empty value, 0 or root means root)
docker ps -q | xargs docker inspect --format '{{.Id}}: User={{.Config.User}}'
```

## Key Security Controls

| Control | Implementation | CIS Section |
|---------|---------------|-------------|
| Non-root user | USER instruction in Dockerfile | 4.1 |
| Read-only rootfs | --read-only flag | 5.13 |
| Drop capabilities | --cap-drop ALL | 5.4 |
| Resource limits | --memory, --cpus, --pids-limit | 5.11, 5.12, 5.29 |
| No new privileges | --security-opt no-new-privileges | 5.26 |
| Signed images | Cosign (the benchmark still names Docker Content Trust) | 4.5 |
| TLS for daemon | daemon.json TLS config | 2.8 |
| Audit logging | auditd rules | 1.1 |

## References

- [CIS Docker Benchmark](https://www.cisecurity.org/benchmark/docker)
- [Docker Security Best Practices](https://docs.docker.com/engine/security/)
- [Docker Bench Security Tool](https://github.com/docker/docker-bench-security)
- [Hadolint - Dockerfile Linter](https://github.com/hadolint/hadolint)
