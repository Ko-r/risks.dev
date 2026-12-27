---
name: hardening-docker-daemon-configuration
description: >-
  Hardens the Docker daemon (dockerd) through /etc/docker/daemon.json with user namespace
  remapping, TLS client authentication, seccomp profiles, and CIS Docker Benchmark controls
  such as icc, no-new-privileges, and live-restore. Use when securing a Docker host's daemon
  to prevent privilege escalation, breakout, or lateral movement, or when auditing daemon
  settings against CIS requirements. Keywords: dockerd, daemon.json, userns-remap,
  no-new-privileges, icc, live-restore, TLS socket. Do not use for hardening images and
  per-container runtime flags - use hardening-docker-containers-for-production.
domain: cybersecurity
subdomain: container-security
tags:
- docker
- daemon-hardening
- container-security
- cis-benchmark
- rootless
- userns-remap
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
- T1553
---

# Hardening Docker Daemon Configuration

> **Note from risks.dev:** We changed this guide on December 26, 2026: installs now use fixed versions and check downloads before running them; corrected settings that stop Docker from starting, what turning off traffic between containers covers, checks that showed nothing, and an outdated Docker Bench image; and replaced Docker Content Trust, which has been shut down, with Cosign.

## Overview

The Docker daemon (`dockerd`) runs with root privileges and controls all container operations. Hardening its configuration through `/etc/docker/daemon.json`, TLS certificates, user namespace remapping, and network restrictions is essential to prevent privilege escalation, lateral movement, and container breakout attacks.


## When to Use

- When deploying or configuring hardening docker daemon configuration capabilities in your environment
- When establishing security controls aligned to compliance requirements
- When building or improving security architecture for this domain
- When conducting security assessments that require this implementation

## Prerequisites

- Docker Engine 24.0+ installed
- Root or sudo access to the Docker host
- OpenSSL for TLS certificate generation
- Understanding of Linux namespaces and cgroups

## Core Hardened daemon.json

```json
{
  "icc": false,
  "userns-remap": "default",
  "no-new-privileges": true,
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "5"
  },
  "storage-driver": "overlay2",
  "live-restore": true,
  "userland-proxy": false,
  "default-ulimits": {
    "nofile": {
      "Name": "nofile",
      "Hard": 65536,
      "Soft": 32768
    },
    "nproc": {
      "Name": "nproc",
      "Hard": 4096,
      "Soft": 2048
    }
  },
  "default-address-pools": [
    {
      "base": "172.17.0.0/16",
      "size": 24
    }
  ],
  "iptables": true,
  "ip-forward": true,
  "ip-masq": true,
  "experimental": false,
  "metrics-addr": "127.0.0.1:9323",
  "max-concurrent-downloads": 3,
  "max-concurrent-uploads": 5,
  "default-runtime": "runc"
}
```

Check the file before each restart, because Docker doesn't start with a mistake in it:

```bash
sudo dockerd --validate --config-file /etc/docker/daemon.json
sudo systemctl restart docker
```

You don't need a line for seccomp: Docker uses its own default profile unless you turn it off. To run containers in [gVisor](https://gvisor.dev/docs/user_guide/quick_start/docker/), install it first and let `sudo runsc install` add its runtime to this file.

## Setting-by-Setting Explanation

### Disable Inter-Container Communication (ICC)

```json
{
  "icc": false
}
```

Stops containers on the default bridge network from reaching each other. It doesn't cover networks that you create: containers in the same one can reach each other on every port, published or not. So give each group of containers that belongs together its own network.

### Enable User Namespace Remapping

```json
{
  "userns-remap": "default"
}
```

Maps container root (UID 0) to a high unprivileged UID on the host. This prevents a container breakout from gaining root on the host.

Turn it on before you put a host to use. On a host that's already running containers, it hides the existing images, containers and volumes until you turn it off again.

```bash
# Verify userns-remap is active
cat /etc/subuid
# Output, for example: dockremap:165536:65536

cat /etc/subgid
# Output, for example: dockremap:165536:65536

# Verify container UID mapping
docker run --rm alpine id
# uid=0(root) gid=0(root) -- but on the host it's the first number from the files above
```

### Disable New Privilege Escalation

```json
{
  "no-new-privileges": true
}
```

Prevents container processes from gaining additional privileges via setuid/setgid binaries or capability escalation.

### Enable Live Restore

```json
{
  "live-restore": true
}
```

Keeps containers running while the daemon is down, for example during an upgrade to a new patch release. It doesn't cover upgrades to a new major version, or Swarm services.

### Disable Userland Proxy

```json
{
  "userland-proxy": false
}
```

Uses iptables rules instead of docker-proxy for port forwarding, reducing attack surface and improving performance.

## TLS Configuration for Remote Docker API

### Generate CA and Server Certificates

```bash
# Create CA
openssl genrsa -aes256 -out ca-key.pem 4096
openssl req -new -x509 -days 365 -key ca-key.pem -sha256 -out ca.pem \
  -subj "/CN=Docker CA"

# Create server key and CSR
openssl genrsa -out server-key.pem 4096
openssl req -subj "/CN=docker-host" -sha256 -new -key server-key.pem -out server.csr

# Create extfile with SANs
echo "subjectAltName = DNS:docker-host,IP:10.0.0.5,IP:127.0.0.1" > extfile.cnf
echo "extendedKeyUsage = serverAuth" >> extfile.cnf

# Sign server certificate
openssl x509 -req -days 365 -sha256 -in server.csr -CA ca.pem -CAkey ca-key.pem \
  -CAcreateserial -out server-cert.pem -extfile extfile.cnf

# Create client key and certificate
openssl genrsa -out key.pem 4096
openssl req -subj "/CN=client" -new -key key.pem -out client.csr
echo "extendedKeyUsage = clientAuth" > extfile-client.cnf
openssl x509 -req -days 365 -sha256 -in client.csr -CA ca.pem -CAkey ca-key.pem \
  -CAcreateserial -out cert.pem -extfile extfile-client.cnf

# Set permissions
chmod 0400 ca-key.pem key.pem server-key.pem
chmod 0444 ca.pem server-cert.pem cert.pem

# Move to Docker TLS directory
sudo mkdir -p /etc/docker/tls
sudo cp ca.pem server-cert.pem server-key.pem /etc/docker/tls/
```

### Configure daemon.json for TLS

Add these lines to the file above:

```json
{
  "tls": true,
  "tlsverify": true,
  "tlscacert": "/etc/docker/tls/ca.pem",
  "tlscert": "/etc/docker/tls/server-cert.pem",
  "tlskey": "/etc/docker/tls/server-key.pem"
}
```

Leave `hosts` out of this file on a server with systemd. Docker's service already sets it, and Docker doesn't start when both do. Run `sudo systemctl edit docker.service` and add the address there. Use the server's own internal address instead of `0.0.0.0`, and let your firewall allow port 2376 only from the machines that need it:

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/dockerd -H fd:// -H tcp://10.0.0.5:2376 --containerd=/run/containerd/containerd.sock
```

```bash
sudo systemctl daemon-reload
sudo systemctl restart docker
```

### Client Connection

```bash
docker --tlsverify \
  --tlscacert=ca.pem \
  --tlscert=cert.pem \
  --tlskey=key.pem \
  -H=tcp://docker-host:2376 version
```

## Docker Socket Protection

```bash
# Restrict socket ownership
sudo chown root:docker /var/run/docker.sock
sudo chmod 660 /var/run/docker.sock

# Audit Docker socket access
sudo auditctl -w /var/run/docker.sock -k docker-socket

# Never mount Docker socket into containers
# BAD: docker run -v /var/run/docker.sock:/var/run/docker.sock ...
```

## Rootless Docker

```bash
# Install rootless Docker from Docker's signed package repository
# (set the repository up first: https://docs.docker.com/engine/install/)
sudo apt-get install -y uidmap docker-ce-rootless-extras
# Run this as your normal user, not root
dockerd-rootless-setuptool.sh install

# Configure environment
export PATH=$HOME/bin:$PATH
export DOCKER_HOST=unix://$XDG_RUNTIME_DIR/docker.sock

# Start rootless daemon
systemctl --user start docker
systemctl --user enable docker

# Verify rootless mode
docker info | grep -i rootless
# rootless (under Security Options)
```

## Image Signing

Docker has retired Content Trust: its signing service for Docker Hub closed on December 8, 2026, and current Docker versions have no `docker trust` command. They also ignore `DOCKER_CONTENT_TRUST=1`, so that setting no longer protects you. Sign images with [Cosign](https://docs.sigstore.dev/cosign/signing/overview/) instead, and check the signature before you run one:

```bash
# Make a key pair once, and keep cosign.key secret
cosign generate-key-pair

# Sign an image by its digest
cosign sign --key cosign.key myregistry.com/myapp@sha256:DIGEST

# Check the signature before you run the image
cosign verify --key cosign.pub myregistry.com/myapp@sha256:DIGEST
```

## Seccomp Profile

```bash
# See which seccomp profile Docker uses (builtin is its own default)
docker info --format '{{.SecurityOptions}}'

# Use custom seccomp profile
docker run --security-opt seccomp=/etc/docker/seccomp/custom.json alpine

# Check that seccomp is on in a running container (2 means on)
docker exec container_name grep Seccomp: /proc/1/status
```

## AppArmor Profile

```bash
# Check AppArmor status
sudo aa-status

# Load your own profile first
sudo apparmor_parser -r /etc/apparmor.d/docker-custom

# Then use it for a container
docker run --security-opt apparmor=docker-custom alpine
```

## Verification Commands

```bash
# Check daemon configuration
docker info

# Verify userns-remap
docker info --format '{{.SecurityOptions}}'

# Check ICC setting
docker network inspect bridge --format '{{.Options}}'

# Audit with Docker Bench. Build it yourself, because the image on Docker Hub is out of date
git clone https://github.com/docker/docker-bench-security.git
docker build --no-cache -t docker-bench-security docker-bench-security
docker run --rm --net host --pid host --userns host --cap-add audit_control \
  -v /etc:/etc:ro \
  -v /usr/bin/containerd:/usr/bin/containerd:ro \
  -v /usr/bin/runc:/usr/bin/runc:ro \
  -v /usr/lib/systemd:/usr/lib/systemd:ro \
  -v /var/lib:/var/lib:ro \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  --label docker_bench_security \
  docker-bench-security
```

## Best Practices

1. **Never expose Docker daemon without TLS** - Always use `--tlsverify` for remote access
2. **Enable user namespace remapping** - Map container root to unprivileged host UID
3. **Disable ICC** - Prevent default bridge network container-to-container communication
4. **Use rootless mode** - Run Docker daemon as non-root where possible
5. **Sign your images** - Check the signature with Cosign before you run one
6. **Configure log rotation** - Prevent log files from filling disk
7. **Use seccomp profiles** - Restrict syscalls available to containers
8. **Audit Docker socket** - Monitor access to /var/run/docker.sock
9. **Run Docker Bench regularly** - Automate CIS benchmark checks
10. **Keep Docker updated** - Apply security patches promptly
