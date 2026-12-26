// Installs corrected on December 19, 2026, so nothing unverified is run.
// Each pinned version's SHA-256 was read from the maker's own release. To move to a
// newer version, change the version and the SHA-256 together.
// guide: [old text, new text] pairs, applied by ../fix-guides.mjs.
const r = String.raw;
export const INSTALLS_DATE = "December 19, 2026";
export const INSTALLS_WHAT = "installs now use fixed versions and check downloads before running them";

const NEWER = "To use a newer release, change the version and the SHA-256 together, using the maker's release page.";
const GRYPE = r`# Download a fixed release, and only install it if the SHA-256 matches
# ${NEWER}
curl -fsSLO https://github.com/anchore/grype/releases/download/v0.124.0/grype_0.124.0_linux_amd64.tar.gz
echo "eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe  grype_0.124.0_linux_amd64.tar.gz" | sha256sum -c - && \
  sudo tar -xzf grype_0.124.0_linux_amd64.tar.gz -C /usr/local/bin grype
`;
const TRUFFLEHOG = r`# Download a fixed release, and only install it if the SHA-256 matches
# ${NEWER}
curl -fsSLO https://github.com/trufflesecurity/trufflehog/releases/download/v3.100.2/trufflehog_3.100.2_linux_amd64.tar.gz
echo "95768c11ecada399e88df145e9ea00fee3a83f473a63498892b492b168b06ee6  trufflehog_3.100.2_linux_amd64.tar.gz" | sha256sum -c - && \
  sudo tar -xzf trufflehog_3.100.2_linux_amd64.tar.gz -C /usr/local/bin trufflehog
`;
const JOBS = "https://raw.githubusercontent.com/aquasecurity/kube-bench";

export const INSTALLS = {
  "detecting-container-escape-attempts": [
    ["falco:\n  driver:\n    kind: ebpf   # or modern_ebpf for kernel 5.8+\n", "driver:\n  kind: modern_ebpf   # needs kernel 5.8+; the older ebpf driver was removed\nfalco:\n"],
    ["helm install falco falcosecurity/falco \\\n  --namespace falco-system", "helm install falco falcosecurity/falco --version 9.2.2 \\\n  --namespace falco-system"],
  ],
  "detecting-container-escape-with-falco-rules": [
    ["helm install falco falcosecurity/falco \\\n", "helm install falco falcosecurity/falco --version 9.2.2 \\\n"],
    ["--set driver.kind=ebpf \\\n", "--set driver.kind=modern_ebpf \\\n"],
    ["  --set collectors.containerd.enabled=true \\\n  --set collectors.containerd.socket=/run/containerd/containerd.sock\n", "  --set collectors.containerEngine.engines.containerd.enabled=true\n"],
    [
      "# Add Falco GPG key and repo\ncurl -fsSL https://falco.org/repo/falcosecurity-packages.asc | \\\n  sudo gpg --dearmor -o /usr/share/keyrings/falco-archive-keyring.gpg\n",
      "# Download the Falco signing key and check its fingerprint\ncurl -fsSLO https://falco.org/repo/falcosecurity-packages.asc\ngpg --show-keys --with-fingerprint falcosecurity-packages.asc\n# Stop unless it shows: 478B 2FBB C75F 4237 B731  DA43 6510 6822 B35B 1B1F\n# (the trusted key listed at https://falco.org/docs/setup/packages/)\n\n# Trust the key and add the repo\nsudo gpg --dearmor -o /usr/share/keyrings/falco-archive-keyring.gpg falcosecurity-packages.asc\n",
    ],
    ["sudo apt-get install -y falco\n", "sudo apt-get install -y falco=0.45.2\n"],
  ],
  "detecting-network-anomalies-with-zeek": [
    ["# Or install from source for latest version\ngit clone --recursive https://github.com/zeek/zeek\n", "# Or build a fixed release from source (releases: https://github.com/zeek/zeek/releases)\ngit clone --recursive --branch v9.0.2 https://github.com/zeek/zeek\n"],
  ],
  "exploiting-bgp-hijacking-vulnerabilities": [
    [
      'sudo bash -c "$(curl -sL https://get.containerlab.dev)"\n',
      r`# Download a fixed release, and only install it if the SHA-256 matches
# ${NEWER}
curl -fsSLO https://github.com/srl-labs/containerlab/releases/download/v0.83.0/containerlab_0.83.0_linux_amd64.deb
echo "679bce04e29f9f96784b6415d04675bb57ab52ffac3a63277f6157ee3635b998  containerlab_0.83.0_linux_amd64.deb" | sha256sum -c - && \
  sudo apt-get install -y ./containerlab_0.83.0_linux_amd64.deb
`,
    ],
  ],
  "exploiting-nosql-injection-vulnerabilities": [
    ["cd NoSQLMap\npython setup.py install\n", "cd NoSQLMap\n# Use a fixed revision (February 2026); read setup.py before running it\ngit checkout 5a6dc7a0477345a424bc66f76cb7a2634c61a3af\npython setup.py install\n"],
  ],
  "extracting-windows-event-logs-artifacts": [
    [
      "wget https://github.com/WithSecureLabs/chainsaw/releases/latest/download/chainsaw_all_platforms+rules.zip\nunzip chainsaw_all_platforms+rules.zip -d /opt/chainsaw\n",
      r`# Download a fixed release, and only unpack it if the SHA-256 matches
# ${NEWER}
curl -fsSL -o chainsaw.zip "https://github.com/WithSecureOpenSource/chainsaw/releases/download/v2.18.1/chainsaw_all_platforms%2Brules.zip"
echo "d6626cef5f48e93f1b7f93b5e7eccdf39098c07bc1e555553f4e870bb6a4adf8  chainsaw.zip" | sha256sum -c - && \
  sudo unzip -q chainsaw.zip -d /opt && \
  sudo install -m 755 /opt/chainsaw/chainsaw_x86_64-unknown-linux-gnu /opt/chainsaw/chainsaw
`,
    ],
    [
      "wget https://github.com/Yamato-Security/hayabusa/releases/latest/download/hayabusa-linux-x64-musl.zip\nunzip hayabusa-linux-x64-musl.zip -d /opt/hayabusa\n",
      r`# Download a fixed release, and only unpack it if the SHA-256 matches
curl -fsSLO https://github.com/Yamato-Security/hayabusa/releases/download/v4.5.2/hayabusa-4.5.2-lin-x64-musl.zip
echo "cc9c2e6fd45157f471ba5b79863f0e1981457ee965b1ce99273d46bf88b01274  hayabusa-4.5.2-lin-x64-musl.zip" | sha256sum -c - && \
  sudo unzip -q hayabusa-4.5.2-lin-x64-musl.zip -d /opt/hayabusa && \
  sudo install -m 755 /opt/hayabusa/hayabusa-4.5.2-lin-x64-musl /opt/hayabusa/hayabusa
`,
    ],
  ],
  "hardening-docker-daemon-configuration": [
    ["# Install rootless Docker\ncurl -fsSL https://get.docker.com/rootless | sh\n", "# Install rootless Docker from Docker's signed package repository\n# (set the repository up first: https://docs.docker.com/engine/install/)\nsudo apt-get install -y uidmap docker-ce-rootless-extras\n# Run this as your normal user, not root\ndockerd-rootless-setuptool.sh install\n"],
  ],
  "implementing-ebpf-security-monitoring": [
    ["helm install tetragon cilium/tetragon -n kube-system \\\n", "helm install tetragon cilium/tetragon --version 1.8.0 -n kube-system \\\n"],
    ["helm upgrade tetragon cilium/tetragon -n kube-system \\\n", "helm upgrade tetragon cilium/tetragon --version 1.8.0 -n kube-system \\\n"],
    [
      "curl -LO https://github.com/cilium/tetragon/releases/latest/download/tetragon-linux-amd64.tar.gz\ntar xzf tetragon-linux-amd64.tar.gz\nsudo cp tetragon /usr/local/bin/\nsudo cp tetra /usr/local/bin/\n\n# Start tetragon daemon\nsudo tetragon --btf /sys/kernel/btf/vmlinux &\n",
      r`# Download a fixed release, and only unpack it if the SHA-256 matches
# ${NEWER}
curl -fsSLO https://github.com/cilium/tetragon/releases/download/v1.8.0/tetragon-v1.8.0-amd64.tar.gz
echo "e88691c5f05a2a61aba58974a080603050b924c7f13ecc06f3d05172feb05f59  tetragon-v1.8.0-amd64.tar.gz" | sha256sum -c - && \
  tar -xzf tetragon-v1.8.0-amd64.tar.gz

# Read the install script, then run it. It sets Tetragon up as a system service
less tetragon-v1.8.0-amd64/install.sh
(cd tetragon-v1.8.0-amd64 && sudo ./install.sh)
sudo systemctl status tetragon
`,
    ],
  ],
  "implementing-image-provenance-verification-with-cosign": [
    ["# Install via Go\ngo install github.com/sigstore/cosign/v2/cmd/cosign@latest\n", "# This guide uses Cosign 2. Cosign 3 changes some defaults, so check its release notes before moving to it\n\n# Install via Go, which checks the download against Go's public checksum database\ngo install github.com/sigstore/cosign/v2/cmd/cosign@v2.6.6\n"],
    ["# Install via Homebrew\nbrew install cosign\n", "# Install via Homebrew (this may install Cosign 3)\nbrew install cosign\n"],
    [
      '# Install via script\ncurl -O -L "https://github.com/sigstore/cosign/releases/latest/download/cosign-linux-amd64"\nsudo mv cosign-linux-amd64 /usr/local/bin/cosign\nsudo chmod +x /usr/local/bin/cosign\n',
      r`# Or download a fixed release, and only install it if the SHA-256 matches
curl -fsSLO https://github.com/sigstore/cosign/releases/download/v2.6.6/cosign-linux-amd64
echo "5fa3aa8eb78b8bdb29f129ee080a7581b411fa2240e270174f8b0ce18ef78905  cosign-linux-amd64" | sha256sum -c - && \
  sudo install -m 755 cosign-linux-amd64 /usr/local/bin/cosign
`,
    ],
    ["helm install policy-controller sigstore/policy-controller \\\n", "helm install policy-controller sigstore/policy-controller --version 0.10.8 \\\n"],
  ],
  "implementing-kubernetes-network-policy-with-calico": [
    [
      "# Install the Tigera operator\nkubectl create -f https://raw.githubusercontent.com/projectcalico/calico/v3.27.0/manifests/tigera-operator.yaml\n\n# Install Calico custom resources\nkubectl create -f https://raw.githubusercontent.com/projectcalico/calico/v3.27.0/manifests/custom-resources.yaml\n",
      r`# Download the manifests and read them before applying anything to the cluster.
# v3.27.0 is an older release: pick one that supports your Kubernetes version, and
# follow that version's own install steps, at https://docs.tigera.io/calico/latest/
for f in tigera-operator custom-resources calicoctl; do
  curl -fsSLO "https://raw.githubusercontent.com/projectcalico/calico/v3.27.0/manifests/$f.yaml"
done
less tigera-operator.yaml custom-resources.yaml calicoctl.yaml

# Install the Tigera operator
kubectl create -f tigera-operator.yaml

# Install Calico custom resources
kubectl create -f custom-resources.yaml
`,
    ],
    ["kubectl apply -f https://raw.githubusercontent.com/projectcalico/calico/v3.27.0/manifests/calicoctl.yaml\n", "kubectl apply -f calicoctl.yaml\n"],
  ],
  "implementing-microsegmentation-with-guardicore": [
    [
      "  -o gc-agent-installer.sh\nchmod +x gc-agent-installer.sh\n",
      "  -o gc-agent-installer.sh\n\n# Check the installer before running it as root. Compare this value with the one\n# shown in your management console, or ask Akamai support for it, and stop if it differs\nsha256sum gc-agent-installer.sh\nless gc-agent-installer.sh\n\nchmod +x gc-agent-installer.sh\n",
    ],
    ["#   -OutFile gc-agent-installer.exe\n", "#   -OutFile gc-agent-installer.exe\n# Only continue if Status is Valid and the signer is the vendor:\n# Get-AuthenticodeSignature .\\gc-agent-installer.exe | Format-List Status, SignerCertificate\n"],
  ],
  "implementing-runtime-security-with-tetragon": [
    ["helm install tetragon cilium/tetragon \\\n", "helm install tetragon cilium/tetragon --version 1.8.0 \\\n"],
    [
      "GOOS=$(go env GOOS)\nGOARCH=$(go env GOARCH)\ncurl -L --remote-name-all \\\n  https://github.com/cilium/tetragon/releases/latest/download/tetra-${GOOS}-${GOARCH}.tar.gz\ntar -xzvf tetra-${GOOS}-${GOARCH}.tar.gz\nsudo install tetra /usr/local/bin/\n",
      r`# Download a fixed release, and only install it if the SHA-256 matches
# ${NEWER}
curl -fsSLO https://github.com/cilium/tetragon/releases/download/v1.8.0/tetra-linux-amd64.tar.gz
echo "56f9835717881e37bcdc4c2d26f3095cbd5485e1b5a73aeb185882f813fe9204  tetra-linux-amd64.tar.gz" | sha256sum -c - && \
  tar -xzvf tetra-linux-amd64.tar.gz && \
  sudo install tetra /usr/local/bin/
`,
    ],
  ],
  "implementing-taxii-server-with-opentaxii": [
    ["pip install medallion &&\n", "pip install medallion==3.0.0 &&\n"],
    ["      --config /app/medallion_config.json\"", "      /app/medallion_config.json\""],
  ],
  "implementing-velociraptor-for-ir-collection": [
    [
      "# Download latest release\nwget https://github.com/Velocidex/velociraptor/releases/latest/download/velociraptor-linux-amd64\n",
      r`# Download a fixed release, and only unpack it if the SHA-256 matches
# ${NEWER}
curl -fsSLO https://github.com/Velocidex/velociraptor/releases/download/v0.77.5/velociraptor-v0.77.5-linux-amd64.gz
echo "41cc22064053d274c3546055689712969f7ddfcf430886ffbdecc6de32af709e  velociraptor-v0.77.5-linux-amd64.gz" | sha256sum -c - && \
  gunzip -c velociraptor-v0.77.5-linux-amd64.gz > velociraptor-linux-amd64 && \
  chmod +x velociraptor-linux-amd64
`,
    ],
  ],
  "implementing-zero-trust-dns-with-nextdns": [
    [
      "sh -c 'sh -e $(curl -sL https://nextdns.io/install)'\n",
      r`# Download a fixed release, and only install it if the SHA-256 matches
# ${NEWER}
curl -fsSLO https://github.com/nextdns/nextdns/releases/download/v1.50.2/nextdns_1.50.2_linux_amd64.deb
echo "e0d121cb1dd2285179d06d289fd6e0d7c133bb5ab0322e6f7c9624980e55be13  nextdns_1.50.2_linux_amd64.deb" | sha256sum -c - && \
  sudo apt-get install -y ./nextdns_1.50.2_linux_amd64.deb
`,
    ],
  ],
  "performing-active-directory-vulnerability-assessment": [
    [
      "# Download PingCastle\nInvoke-WebRequest -Uri \"https://github.com/netwrix/pingcastle/releases/latest/download/PingCastle.zip\" `\n  -OutFile \"PingCastle.zip\"\n",
      "# Download a fixed PingCastle release, and stop if the SHA-256 doesn't match\nInvoke-WebRequest -Uri \"https://github.com/netwrix/pingcastle/releases/download/4.1.3/PingCastle_4.1.3.zip\" `\n  -OutFile \"PingCastle.zip\"\nif ((Get-FileHash PingCastle.zip -Algorithm SHA256).Hash -ne \"163a680e599f25de00a37fe872d2e7e84796d3799390f4876ec94c982071941f\") { throw \"PingCastle.zip failed its SHA-256 check\" }\n",
    ],
    [
      "curl -L https://ghst.ly/getbhce -o docker-compose.yml\ndocker compose up -d\n",
      "# Use the compose file from a fixed release, and read it before starting anything\ncurl -fsSL -o docker-compose.yml \\\n  https://raw.githubusercontent.com/SpecterOps/BloodHound/v9.11.2/examples/docker-compose/docker-compose.yml\nless docker-compose.yml\nBLOODHOUND_TAG=9.11.2 docker compose up -d\n",
    ],
  ],
  "performing-initial-access-with-evilginx3": [
    ["git clone https://github.com/kgretzky/evilginx2.git\n", "git clone --branch v3.3.0 https://github.com/kgretzky/evilginx2.git\n"],
  ],
  "performing-kubernetes-cis-benchmark-with-kube-bench": [
    [
      "# Binary installation\ncurl -L https://github.com/aquasecurity/kube-bench/releases/download/v0.7.3/kube-bench_0.7.3_linux_amd64.tar.gz | tar xz\nsudo mv kube-bench /usr/local/bin/\n",
      r`# Download a fixed release, and only install it if the SHA-256 matches
# ${NEWER}
curl -fsSLO https://github.com/aquasecurity/kube-bench/releases/download/v0.17.0/kube-bench_0.17.0_linux_amd64.deb
echo "b27cf4a73bcb411dfa17da14ae219c52b4be2825d623677c62c46fcd7fdc609a  kube-bench_0.17.0_linux_amd64.deb" | sha256sum -c - && \
  sudo apt-get install -y ./kube-bench_0.17.0_linux_amd64.deb

# To run it in the cluster instead, download the job files and read them first.
# They ask for access to the host. The sed command fixes the image version
for f in job job-master job-node; do
  curl -fsSLO "${JOBS}/v0.17.0/$f.yaml"
done
sed -i 's|kube-bench:latest|kube-bench:v0.17.0|' job-master.yaml job-node.yaml
less job.yaml job-master.yaml job-node.yaml
`,
    ],
    [`# Run as Kubernetes Job\nkubectl apply -f ${JOBS}/main/job.yaml\n`, "# Run as Kubernetes Job\nkubectl apply -f job.yaml\n"],
    [`kubectl apply -f ${JOBS}/main/job-master.yaml\nkubectl apply -f ${JOBS}/main/job-node.yaml\n`, "kubectl apply -f job-master.yaml\nkubectl apply -f job-node.yaml\n"],
    [`          kubectl apply -f ${JOBS}/main/job.yaml\n`, `          kubectl apply -f ${JOBS}/v0.17.0/job.yaml\n`],
  ],
  "performing-kubernetes-penetration-testing": [
    [`kubectl apply -f ${JOBS}/main/job.yaml\n`, `# Read the job file first: it asks for access to the host\ncurl -fsSLO ${JOBS}/v0.17.0/job.yaml\nless job.yaml\nkubectl apply -f job.yaml\n`],
    [
      "curl -s https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh | /bin/bash\n",
      r`# Download a fixed release, and only install it if the SHA-256 matches
# ${NEWER}
curl -fsSLO https://github.com/kubescape/kubescape/releases/download/v4.0.23/kubescape_4.0.23_linux_amd64.deb
echo "eb63307b6900678b100655c9decb18b22d2b50fc9add40a412b552734c308987  kubescape_4.0.23_linux_amd64.deb" | sha256sum -c - && \
  sudo apt-get install -y ./kubescape_4.0.23_linux_amd64.deb
`,
    ],
  ],
  "performing-purple-team-exercise": [
    [
      "IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)\nInstall-AtomicRedTeam -getAtomics\n",
      "# Download the installer from a fixed revision, and read it before running it\n$rev = 'ad1356ae4fdeffa9e9a5f7e76af8310620af762c'   # release v2.3.0\nIWR \"https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/$rev/install-atomicredteam.ps1\" -UseBasicParsing -OutFile install-atomicredteam.ps1\nnotepad .\\install-atomicredteam.ps1\n. .\\install-atomicredteam.ps1\n# -getAtomics downloads the newest attack tests, which aren't fixed to a version.\n# Read each test with Invoke-AtomicTest <ID> -ShowDetails before running it\nInstall-AtomicRedTeam -Branch $rev -getAtomics\n",
    ],
  ],
  "scanning-container-images-with-grype": [
    ["- Grype CLI installed (`curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin`)\n", "- Grype CLI installed (see Install Grype below)\n"],
    ["# Install via script\ncurl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin\n", GRYPE],
  ],
  "scanning-kubernetes-manifests-with-kubesec": [
    [
      "# Linux/macOS\ncurl -sSL https://github.com/controlplaneio/kubesec/releases/latest/download/kubesec_linux_amd64.tar.gz | \\\n  tar xz -C /usr/local/bin/ kubesec\n",
      r`# Linux: download a fixed release, and only install it if the SHA-256 matches
# ${NEWER}
curl -fsSLO https://github.com/controlplaneio/kubesec/releases/download/v2.15.0/kubesec_linux_amd64.tar.gz
echo "69a03d83c53112499971755de4741d149d9ed0ab5cdea4682efb5cf95c6ef8e7  kubesec_linux_amd64.tar.gz" | sha256sum -c - && \
  sudo tar -xzf kubesec_linux_amd64.tar.gz -C /usr/local/bin/ kubesec
`,
    ],
    [
      "          curl -sSL https://github.com/controlplaneio/kubesec/releases/latest/download/kubesec_linux_amd64.tar.gz | \\\n            tar xz -C /usr/local/bin/ kubesec\n",
      r`          curl -fsSLO https://github.com/controlplaneio/kubesec/releases/download/v2.15.0/kubesec_linux_amd64.tar.gz
          echo "69a03d83c53112499971755de4741d149d9ed0ab5cdea4682efb5cf95c6ef8e7  kubesec_linux_amd64.tar.gz" | sha256sum -c -
          sudo tar -xzf kubesec_linux_amd64.tar.gz -C /usr/local/bin/ kubesec
`,
    ],
  ],
  "securing-container-registry-images": [
    ["- Grype installed (`curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh`)\n", "- Grype installed from a [fixed release](https://github.com/anchore/grype/releases/tag/v0.124.0), after checking the download against that release's checksums file\n"],
    ["cosign/v2/cmd/cosign@latest`)", "cosign/v2/cmd/cosign@v2.6.6`)"],
    ["- Syft installed for SBOM generation (`curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh`)\n", "- Syft installed for SBOM generation from a [fixed release](https://github.com/anchore/syft/releases/tag/v1.58.0), after checking the download against that release's checksums file\n"],
  ],
  // The second batch: guides the original bug report missed.
  "analyzing-docker-container-forensics": [
    [
      "wget https://github.com/wagoodman/dive/releases/latest/download/dive_linux_amd64.deb\nsudo dpkg -i dive_linux_amd64.deb\n",
      r`# Download a fixed release, and only install it if the SHA-256 matches
# ${NEWER}
curl -fsSLO https://github.com/wagoodman/dive/releases/download/v0.13.1/dive_0.13.1_linux_amd64.deb
echo "0c20d18f0cc87e6e982a3289712ac3aa9fc364ba973109d1da3a473232640571  dive_0.13.1_linux_amd64.deb" | sha256sum -c - && \
  sudo dpkg -i dive_0.13.1_linux_amd64.deb
`,
    ],
  ],
  "auditing-foundry-smart-contract-security": [
    [
      "- **Foundry** installed (`forge`, `cast`, `anvil`): `curl -L https://foundry.paradigm.xyz | bash && foundryup`\n",
      r`- **Foundry** installed (§forge§, §cast§, §anvil§). Download a fixed release, and only install it if the SHA-256 matches. ${NEWER}
  §§§bash
  curl -fsSLO https://github.com/foundry-rs/foundry/releases/download/v1.11.0/foundry_v1.11.0_linux_amd64.tar.gz
  echo "efd0d8fedb6d8d07c33a66ce3743fe146b63d5f7f673f3e5b77538a0e9088b99  foundry_v1.11.0_linux_amd64.tar.gz" | sha256sum -c - && \
    sudo tar -xzf foundry_v1.11.0_linux_amd64.tar.gz -C /usr/local/bin
  §§§
`.replaceAll("§", "`"),
    ],
  ],
  "auditing-kubernetes-rbac-privilege-escalation": [
    [
      "  curl -L https://github.com/PaloAltoNetworks/rbac-police/releases/latest/download/rbac-police-linux-amd64 -o rbac-police\n  chmod +x rbac-police\n",
      r`  # Only use the download if its SHA-256 matches
  curl -fsSL -o rbac-police https://github.com/PaloAltoNetworks/rbac-police/releases/download/v1.1.2/rbac-police_v1.1.2_linux_amd64
  echo "79945b6a16c04fc11d6777b62c0193d91fe783bba54bad1f66204773ad822155  rbac-police" | sha256sum -c - && \
    chmod +x rbac-police
`,
    ],
  ],
  "auditing-mcp-servers-for-tool-poisoning": [
    [
      "# uv provides uvx (recommended runner for mcp-scan)\ncurl -LsSf https://astral.sh/uv/install.sh | sh    # or: pipx install uv\n\n# mcp-scan (Invariant Labs) — no global install needed with uvx\nuvx mcp-scan@latest --help\n\n# For the runtime proxy mode (separate extra)\nuvx --with \"mcp-scan[proxy]\" mcp-scan@latest proxy --help\n",
      r`# uv provides uvx, which runs the scanner. Download a fixed release, and only
# install it if the SHA-256 matches (or run: pipx install uv==0.14.0)
# ${NEWER}
curl -fsSLO https://github.com/astral-sh/uv/releases/download/0.14.0/uv-x86_64-unknown-linux-gnu.tar.gz
echo "5ef099434875a9c9178db4c6d058b829f9b0619aaf9258ee38dec848acc216b9  uv-x86_64-unknown-linux-gnu.tar.gz" | sha256sum -c - && \
  mkdir -p ~/.local/bin && \
  tar -xzf uv-x86_64-unknown-linux-gnu.tar.gz --strip-components=1 -C ~/.local/bin

# mcp-scan is now called Snyk Agent Scan. It needs a free Snyk account and token,
# and sends tool descriptions to Snyk for analysis
export SNYK_TOKEN=your-api-token
uvx snyk-agent-scan@0.7.4 --help
`,
    ],
    ["- Optionally enforce runtime guardrails with the mcp-scan proxy.\n", "- Optionally add runtime guardrails.\n"],
    ["mcp-scan auto-discovers known config locations; you can also pass a path explicitly.\n", "The scanner finds known config locations by itself; you can also pass a path.\n\n> **Scan inside a container or a spare virtual machine.** To read tool descriptions, the scanner starts the MCP servers listed in the config, so a malicious server would run. It asks before each one: read the command before saying yes, and don't use `--dangerously-run-mcp-servers`.\n"],
    ["uvx mcp-scan@latest\n\n", "uvx snyk-agent-scan@0.7.4\n\n"],
    ["uvx mcp-scan@latest ~/.vscode/mcp.json\n", "uvx snyk-agent-scan@0.7.4 ~/.vscode/mcp.json\n"],
    ["uvx mcp-scan@latest --json ~/.cursor/mcp.json > mcp_scan_report.json\n", "uvx snyk-agent-scan@0.7.4 --json ~/.cursor/mcp.json > mcp_scan_report.json\n"],
    ["uvx mcp-scan@latest inspect ~/.cursor/mcp.json\n", "uvx snyk-agent-scan@0.7.4 inspect ~/.cursor/mcp.json\n"],
    ["mcp-scan tracks tool description hashes so a later silent change is flagged. Run scans on a schedule; a hash mismatch on a previously approved tool indicates a rug pull.\n", "The current scanner doesn't document hash tracking, so keep your own copy of the approved descriptions and compare on a schedule. A change to a tool you already approved may be a rug pull.\n"],
    ["# Re-run regularly; mcp-scan reports changed tool hashes since last approval\nuvx mcp-scan@latest ~/.cursor/mcp.json\n", "# Once, after reviewing the descriptions\nuvx snyk-agent-scan@0.7.4 inspect --json ~/.cursor/mcp.json > approved.json\n\n# Regularly: any difference in a tool description needs a new review\nuvx snyk-agent-scan@0.7.4 inspect --json ~/.cursor/mcp.json > today.json\ndiff approved.json today.json\n"],
    ["For continuous protection, route agent MCP traffic through the mcp-scan proxy, which checks tool calls, data-flow constraints, PII, and indirect injection in real time.\n\n```bash\nuvx --with \"mcp-scan[proxy]\" mcp-scan@latest proxy\n```\n", "The old mcp-scan proxy is no longer part of the scanner. For continuous protection, keep your AI app's approval prompt on for every tool that changes or sends data, and allow only the tools you reviewed.\n"],
    ["| mcp-scan | Static + runtime MCP security scanner | https://github.com/invariantlabs-ai/mcp-scan |", "| Snyk Agent Scan (formerly mcp-scan) | MCP security scanner | https://github.com/snyk/agent-scan |"],
    ["| mcp-scan tool pinning (hash) |", "| Compare saved tool descriptions (step 3) |"],
  ],
  "building-c2-infrastructure-with-sliver-framework": [
    ["   curl https://sliver.sh/install | sudo bash\n", "   # Download the installer and read it before running it as root.\n   # It checks the Sliver files it downloads against the maker's signing key\n   curl -fsSL https://sliver.sh/install -o sliver-install.sh\n   less sliver-install.sh\n   sudo bash sliver-install.sh\n"],
  ],
  "deploying-cloudflare-access-for-zero-trust": [
    [
      "curl -L https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64.deb \\\n  -o cloudflared.deb\nsudo dpkg -i cloudflared.deb\n",
      r`# Download a fixed release, and only install it if the SHA-256 matches
# ${NEWER}
curl -fsSLO https://github.com/cloudflare/cloudflared/releases/download/2026.12.2/cloudflared-linux-amd64.deb
echo "a260a36f2ca67f64f71c8cdfda0e1c7a5c8bc32c6da0bb186f4a3e4481a11ac9  cloudflared-linux-amd64.deb" | sha256sum -c - && \
  sudo dpkg -i cloudflared-linux-amd64.deb
`,
    ],
  ],
  "deploying-tailscale-for-zero-trust-vpn": [
    [
      "# Add Tailscale repository and install\ncurl -fsSL https://tailscale.com/install.sh | sh\n",
      r`# Debian/Ubuntu: download Tailscale's signing key and check its fingerprint
. /etc/os-release
curl -fsSL "https://pkgs.tailscale.com/stable/$ID/$VERSION_CODENAME.noarmor.gpg" -o tailscale.gpg
gpg --show-keys --with-fingerprint tailscale.gpg
# Stop unless it shows: 2596 A99E AAB3 3821 893C  0A79 458C A832 957F 5868

# Trust the key, add the signed repository and install
sudo install -m 644 tailscale.gpg /usr/share/keyrings/tailscale-archive-keyring.gpg
curl -fsSL "https://pkgs.tailscale.com/stable/$ID/$VERSION_CODENAME.tailscale-keyring.list" | \
  sudo tee /etc/apt/sources.list.d/tailscale.list
sudo apt-get update && sudo apt-get install -y tailscale
# Other systems: https://tailscale.com/download/linux
`,
    ],
    [
      "wget https://github.com/juanfont/headscale/releases/latest/download/headscale_linux_amd64\nchmod +x headscale_linux_amd64\nsudo mv headscale_linux_amd64 /usr/local/bin/headscale\n",
      r`# Download a fixed release, and only install it if the SHA-256 matches
# ${NEWER}
curl -fsSLO https://github.com/juanfont/headscale/releases/download/v0.29.8/headscale_0.29.8_linux_amd64
echo "4f55dc066924bdc234a4b300c7330df4fbd89d42ba180176b6335d4a3c19759b  headscale_0.29.8_linux_amd64" | sha256sum -c - && \
  sudo install -m 755 headscale_0.29.8_linux_amd64 /usr/local/bin/headscale
`,
    ],
  ],
  "detecting-aws-credential-exposure-with-trufflehog": [
    ["(`brew install trufflehog` or `pip install trufflehog`)", "(`brew install trufflehog`, or the fixed release in Step 1)"],
    [
      "# Install TruffleHog v3\npip install trufflehog\n\n# Or install from binary release\ncurl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b /usr/local/bin\n",
      r`# Install TruffleHog v3. Don't install it with pip: PyPI only has version 2,
# last updated in 2021, and the commands below don't work with it
${TRUFFLEHOG}`,
    ],
    ["        uses: trufflesecurity/trufflehog@main\n        with:\n", "        # Fixed to release v3.100.2, because a tag or branch can be changed later\n        uses: trufflesecurity/trufflehog@1b6c76a75e7c73c7b84fab503cc15fe4d3b1a821\n        with:\n          version: 3.100.2\n"],
    ["image: trufflesecurity/trufflehog:latest", "image: trufflesecurity/trufflehog:3.100.2"],
  ],
  "testing-for-sensitive-data-exposure": [
    ["- **trufflehog**: Secret scanning tool (`pip install trufflehog`)\n", "- **trufflehog**: Secret scanning tool, version 3, from a [fixed release](https://github.com/trufflesecurity/trufflehog/releases/tag/v3.100.2) after checking the download against that release's checksums file. Don't use `pip`: it installs version 2, which is out of date and lacks the commands below\n"],
    ["(`go install github.com/gitleaks/gitleaks/v8@latest`)", "(`go install github.com/zricethezav/gitleaks/v8@v8.30.1`; the Go package keeps the author's old name)"],
  ],
  "escaping-containers-to-host": [
    [
      "-o amicontained\n  chmod +x amicontained\n",
      r`-o amicontained
  # Only use the download if its SHA-256 matches
  echo "d8c49e2cf44ee9668219acd092ed961fc1aa420a6e036e0822d7a31033776c9f  amicontained" | sha256sum -c - && \
    chmod +x amicontained
`,
    ],
    [
      "  curl -L https://github.com/cdk-team/CDK/releases/latest/download/cdk_linux_amd64 -o cdk\n  chmod +x cdk\n",
      r`  curl -fsSL https://github.com/cdk-team/CDK/releases/download/v1.5.6/cdk_linux_amd64 -o cdk
  echo "c6a222d823fb49a82381dbbcecbc57cd6f9d03c4222ec8c280289b6627beceb9  cdk" | sha256sum -c - && \
    chmod +x cdk
`,
    ],
  ],
  "generating-and-analyzing-sboms": [
    [
      "- Install Syft and Grype (official install scripts):\n  ```bash\n  curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin\n  curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin\n",
      r`- Install Syft and Grype from fixed releases, only if each SHA-256 matches. ${NEWER}
  §§§bash
  curl -fsSLO https://github.com/anchore/syft/releases/download/v1.58.0/syft_1.58.0_linux_amd64.tar.gz
  echo "8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8  syft_1.58.0_linux_amd64.tar.gz" | sha256sum -c - && \
    sudo tar -xzf syft_1.58.0_linux_amd64.tar.gz -C /usr/local/bin syft
  curl -fsSLO https://github.com/anchore/grype/releases/download/v0.124.0/grype_0.124.0_linux_amd64.tar.gz
  echo "eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe  grype_0.124.0_linux_amd64.tar.gz" | sha256sum -c - && \
    sudo tar -xzf grype_0.124.0_linux_amd64.tar.gz -C /usr/local/bin grype
`.replaceAll("§", "`"),
    ],
    ["cosign/v2/cmd/cosign@latest\n", "cosign/v2/cmd/cosign@v2.6.6\n"],
  ],
  "generating-forensic-timelines-with-hayabusa": [
    [
      "  curl -LO https://github.com/Yamato-Security/hayabusa/releases/latest/download/hayabusa-3.0.0-lin-x64-gnu.zip\n  unzip hayabusa-*.zip && cd hayabusa-*\n  ./hayabusa-3.0.0-lin-x64-gnu --version\n",
      r`  # Download a fixed release, and only unpack it if the SHA-256 matches
  # ${NEWER}
  curl -fsSLO https://github.com/Yamato-Security/hayabusa/releases/download/v4.5.2/hayabusa-4.5.2-lin-x64-gnu.zip
  echo "2e8b61c3ec33bb28648c8449a312a8cf83883052be8994cec6e811a65f12680f  hayabusa-4.5.2-lin-x64-gnu.zip" | sha256sum -c - && \
    unzip -q hayabusa-4.5.2-lin-x64-gnu.zip -d hayabusa && cd hayabusa && \
    chmod +x hayabusa-4.5.2-lin-x64-gnu && ./hayabusa-4.5.2-lin-x64-gnu help
`,
    ],
    ["git clone https://github.com/Yamato-Security/hayabusa.git --recursive\n", "git clone --branch v4.5.2 https://github.com/Yamato-Security/hayabusa.git --recursive\n"],
  ],
  "implementing-bgp-security-with-rpki": [
    ["# Install Routinator on Ubuntu\nsudo apt install -y routinator\n", "# Install Routinator from NLnet Labs' signed package repository. Set the repository up first:\n# https://routinator.docs.nlnetlabs.nl/en/stable/installation.html\nsudo apt install -y routinator\n"],
    [
      "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh\ncargo install routinator\n\n# Initialize Routinator (accept TALs)\nroutinator init --accept-arin-rpa\n",
      r`# Download a fixed release of the Rust installer, and only run it if the SHA-256 matches
curl -fsSLO https://static.rust-lang.org/rustup/archive/1.29.4/x86_64-unknown-linux-gnu/rustup-init
echo "dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13  rustup-init" | sha256sum -c - && \
  chmod +x rustup-init && ./rustup-init
. "$HOME/.cargo/env"
cargo install --locked routinator@0.16.2

# There's no setup step: the "init" command was removed, and the trust anchors are built in
`,
    ],
  ],
  "implementing-sigstore-for-software-signing": [
    ["cosign/v2/cmd/cosign@latest`", "cosign/v2/cmd/cosign@v2.6.6`"],
    [
      "`curl -LO https://github.com/sigstore/cosign/releases/latest/download/cosign-linux-amd64 && chmod +x cosign-linux-amd64 && sudo mv cosign-linux-amd64 /usr/local/bin/cosign`",
      "`curl -fsSLO https://github.com/sigstore/cosign/releases/download/v2.6.6/cosign-linux-amd64 && echo \"5fa3aa8eb78b8bdb29f129ee080a7581b411fa2240e270174f8b0ce18ef78905  cosign-linux-amd64\" | sha256sum -c - && sudo install -m 755 cosign-linux-amd64 /usr/local/bin/cosign`",
    ],
  ],
  "operating-sliver-c2": [
    [
      "# Official installer (downloads latest sliver-server + client)\ncurl https://sliver.sh/install | sudo bash\n\n# Or download specific release binaries from GitHub\nwget https://github.com/BishopFox/sliver/releases/latest/download/sliver-server_linux\nwget https://github.com/BishopFox/sliver/releases/latest/download/sliver-client_linux\nchmod +x sliver-server_linux sliver-client_linux\n",
      r`# Official installer: read it before running it as root. It checks the Sliver
# files it downloads against the maker's signing key
curl -fsSL https://sliver.sh/install -o sliver-install.sh
less sliver-install.sh
sudo bash sliver-install.sh

# Or download a fixed release, and only use it if each SHA-256 matches
# ${NEWER}
curl -fsSL -o sliver-server_linux https://github.com/BishopFox/sliver/releases/download/v1.7.9/sliver-server_linux-amd64
curl -fsSL -o sliver-client_linux https://github.com/BishopFox/sliver/releases/download/v1.7.9/sliver-client_linux-amd64
echo "6c54ea94961f15de22bb765911b850d054e66f69069e4b799ab7cc3134e8ef36  sliver-server_linux" | sha256sum -c - && chmod +x sliver-server_linux
echo "9f66bd5d55ec190905688184b029032a0e8c454ff83b76c91884f65384207672  sliver-client_linux" | sha256sum -c - && chmod +x sliver-client_linux
`,
    ],
  ],
  "performing-phishing-simulation-with-gophish": [
    ["docker pull gophish/gophish\ndocker run -d --name gophish -p 3333:3333 -p 8080:80 gophish/gophish\n", "docker pull gophish/gophish:0.12.1\ndocker run -d --name gophish -p 3333:3333 -p 8080:80 gophish/gophish:0.12.1\n"],
    [
      "wget https://github.com/gophish/gophish/releases/latest/download/gophish-v0.12.1-linux-64bit.zip\nunzip gophish-v0.12.1-linux-64bit.zip\nchmod +x gophish\n",
      r`# Download a fixed release, and only unpack it if the SHA-256 matches
curl -fsSLO https://github.com/gophish/gophish/releases/download/v0.12.1/gophish-v0.12.1-linux-64bit.zip
echo "44f598c1eeb72c3b08fa73d57049022d96cea2872283b87a73d21af78a2c6d47  gophish-v0.12.1-linux-64bit.zip" | sha256sum -c - && \
  unzip gophish-v0.12.1-linux-64bit.zip && \
  chmod +x gophish
`,
    ],
  ],
  "scanning-iac-and-images-with-trivy": [
    ["# RHEL/CentOS (YUM repository), macOS (Homebrew), and install script\nbrew install trivy\ncurl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sudo sh -s -- -b /usr/local/bin\n",
      r`# macOS (Homebrew)
brew install trivy

# Any Linux: download a fixed release, and only install it if the SHA-256 matches
# ${NEWER}
curl -fsSLO https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz
echo "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6  trivy_0.77.0_Linux-64bit.tar.gz" | sha256sum -c - && \
  sudo tar -xzf trivy_0.77.0_Linux-64bit.tar.gz -C /usr/local/bin trivy
`,
    ],
    ["aquasec/trivy:latest image python:3.10-alpine", "aquasec/trivy:0.77.0 image python:3.10-alpine"],
    ["  uses: aquasecurity/trivy-action@master\n", "  # Fixed to release v0.36.0, because a tag or branch can be changed later\n  uses: aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25\n"],
  ],
  "verifying-build-provenance-with-slsa-sigstore": [
    ["cosign/v2/cmd/cosign@latest\n", "cosign/v2/cmd/cosign@v2.6.6\n"],
    ["slsa-verifier/v2/cli/slsa-verifier@latest\n", "slsa-verifier/v2/cli/slsa-verifier@v2.7.1\n"],
    [
      "  # or:\n  curl -sSL https://github.com/slsa-framework/slsa-verifier/releases/latest/download/slsa-verifier-linux-amd64 \\\n    -o /usr/local/bin/slsa-verifier && chmod +x /usr/local/bin/slsa-verifier\n",
      r`  # or download a fixed release, and only install it if the SHA-256 matches:
  curl -fsSLO https://github.com/slsa-framework/slsa-verifier/releases/download/v2.7.1/slsa-verifier-linux-amd64
  echo "946dbec729094195e88ef78e1734324a27869f03e2c6bd2f61cbc06bd5350339  slsa-verifier-linux-amd64" | sha256sum -c - && \
    sudo install -m 755 slsa-verifier-linux-amd64 /usr/local/bin/slsa-verifier
`,
    ],
  ],
};

// Extra words for the note on guides where more than the install changed.
export const INSTALLS_MORE = {
  "auditing-mcp-servers-for-tool-poisoning": "replaced mcp-scan with Snyk Agent Scan, its new name, and removed features it no longer has",
  "detecting-aws-credential-exposure-with-trufflehog": "corrected the TruffleHog install, which gave an old version",
  "testing-for-sensitive-data-exposure": "corrected the TruffleHog install, which gave an old version",
  "implementing-bgp-security-with-rpki": "removed a Routinator command that no longer exists",
};

// Every fixed version in the guides above. "npm run checkup" compares these with the
// makers' newest releases. "major" keeps a tool on the major version its guide is written for.
export const TOOLS = [
  { repo: "anchore/grype", version: "0.124.0", osv: "Go github.com/anchore/grype" },
  { repo: "anchore/syft", version: "1.58.0", osv: "Go github.com/anchore/syft" },
  { repo: "aquasecurity/kube-bench", version: "0.17.0", osv: "Go github.com/aquasecurity/kube-bench" },
  { repo: "aquasecurity/trivy", version: "0.77.0", osv: "Go github.com/aquasecurity/trivy" },
  { repo: "aquasecurity/trivy-action", version: "0.36.0", osv: "GitHub Actions aquasecurity/trivy-action" },
  { repo: "astral-sh/uv", version: "0.14.0", osv: "PyPI uv" },
  { repo: "BishopFox/sliver", version: "1.7.9", osv: "Go github.com/bishopfox/sliver" },
  { repo: "cdk-team/CDK", version: "1.5.6" },
  { repo: "cilium/tetragon", version: "1.8.0", osv: "Go github.com/cilium/tetragon" },
  { repo: "cloudflare/cloudflared", version: "2026.12.2" },
  { repo: "controlplaneio/kubesec", version: "2.15.0", osv: "Go github.com/controlplaneio/kubesec/v2" },
  { repo: "falcosecurity/falco", version: "0.45.2" },
  { repo: "foundry-rs/foundry", version: "1.11.0" },
  { repo: "genuinetools/amicontained", version: "0.4.9" },
  { repo: "gitleaks/gitleaks", version: "8.30.1", osv: "Go github.com/zricethezav/gitleaks/v8" },
  { repo: "gophish/gophish", version: "0.12.1", osv: "Go github.com/gophish/gophish" },
  { repo: "juanfont/headscale", version: "0.29.8", osv: "Go github.com/juanfont/headscale" },
  { repo: "kgretzky/evilginx2", version: "3.3.0" },
  { repo: "kubescape/kubescape", version: "4.0.23", osv: "Go github.com/kubescape/kubescape/v4" },
  { repo: "netwrix/pingcastle", version: "4.1.3" },
  { repo: "nextdns/nextdns", version: "1.50.2" },
  { repo: "NLnetLabs/routinator", version: "0.16.2", osv: "crates.io routinator" },
  { repo: "PaloAltoNetworks/rbac-police", version: "1.1.2" },
  { repo: "redcanaryco/invoke-atomicredteam", version: "2.3.0" },
  { repo: "sigstore/cosign", version: "2.6.6", major: 2, osv: "Go github.com/sigstore/cosign/v2" },
  { repo: "slsa-framework/slsa-verifier", version: "2.7.1", osv: "Go github.com/slsa-framework/slsa-verifier/v2" },
  { repo: "SpecterOps/BloodHound", version: "9.11.2" },
  { repo: "srl-labs/containerlab", version: "0.83.0", osv: "Go github.com/srl-labs/containerlab" },
  { repo: "trufflesecurity/trufflehog", version: "3.100.2", osv: "Go github.com/trufflesecurity/trufflehog/v3" },
  { repo: "Velocidex/velociraptor", version: "0.77.5" },
  { repo: "wagoodman/dive", version: "0.13.1", osv: "Go github.com/wagoodman/dive" },
  { repo: "WithSecureOpenSource/chainsaw", version: "2.18.1" },
  { repo: "Yamato-Security/hayabusa", version: "4.5.2" },
  { repo: "zeek/zeek", version: "9.0.2" },
  { pypi: "medallion", version: "3.0.0", osv: "PyPI medallion" },
  { pypi: "snyk-agent-scan", version: "0.7.4", osv: "PyPI snyk-agent-scan" },
  { helm: "https://falcosecurity.github.io/charts falco", version: "9.2.2" },
  { helm: "https://sigstore.github.io/helm-charts policy-controller", version: "0.10.8" },
  { rustup: true, version: "1.29.4" },
];
