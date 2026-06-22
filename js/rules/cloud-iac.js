/* Berkner Tech Security Scanner - cloud, IaC, container & CI/CD security rule pack */
(function (g) {
  'use strict';
  const BT = (g.BTScan = g.BTScan || {});
  BT.rules = BT.rules || {};

  // ---- shared compliance strings ----
  const CRA_ACCESS = 'CRA (EU) 2024/2847 Annex I Part I(2)(d): protection from unauthorized access';
  const CRA_SURFACE = 'CRA (EU) 2024/2847 Annex I Part I(2)(j): limit attack surfaces';
  const CRA_CONF = 'CRA (EU) 2024/2847 Annex I Part I(2)(e): protect confidentiality (encryption)';
  const CRA_INTEG = 'CRA (EU) 2024/2847 Annex I Part I(2)(f): protect integrity';

  // ---- shared file-pattern constants ----
  const DOCKERFILE_RE = /(^|\/)(dockerfile[^/]*|containerfile[^/]*|[^/]+\.dockerfile)$/i;
  const COMPOSE_RE = /(^|\/)(docker-)?compose[^/]*\.ya?ml$/i;
  const WORKFLOW_RE = /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i;
  const NGINX_RE = /\.conf(\.\w+)?$|(^|\/)nginx[^/]*$|\/(sites-(available|enabled)|conf\.d)\//i;

  // ---- Kubernetes workload gate ----
  const K8S_KIND_RE = /^\s*kind:\s*["']?(Deployment|Pod|StatefulSet|DaemonSet|ReplicaSet|Job|CronJob)\b/m;
  function isK8sWorkload(f) {
    return !!(f && typeof f.content === 'string' && K8S_KIND_RE.test(f.content));
  }
  function k8sScan(f, re) {
    if (!isK8sWorkload(f)) return [];
    const out = [];
    const lines = Array.isArray(f.lines) ? f.lines : [];
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i] || '';
      if (l.length > 2000) continue;
      if (re.test(l)) out.push({ line: i + 1, excerpt: l.trim() });
    }
    return out;
  }

  // ---- Terraform world-open ingress helpers ----
  const TF_OPEN_SRC = /\b(source_ranges|source_address_prefix(es)?)\s*=\s*[^\n]*("0\.0\.0\.0\/0"|"::\/0"|"\*"|"Internet")/i;
  const TF_OPEN_CIDR = /\b(cidr_blocks|ipv6_cidr_blocks|cidr_ipv4|cidr_ipv6)\s*=\s*[^\n]*("0\.0\.0\.0\/0"|"::\/0")/i;
  const TF_IN_MARK = /ingress|\bdirection\s*=\s*["'](Inbound|INGRESS)["']/i;
  const TF_OUT_MARK = /egress|\bdirection\s*=\s*["'](Outbound|EGRESS)["']/i;
  const TF_MGMT_PORT = /\b(from_port|to_port)\s*=\s*["']?(22|3389)\b|\bdestination_port_ranges?\s*=\s*[^\n]*["'](\*|22|3389)["']|\bports\s*=\s*\[[^\]]*["'](22|3389)["']|\bport_range\s*=\s*["']?(22|3389)\b/;
  const TF_ALL_PORTS = /\bprotocol\s*=\s*["']?(-1|all)\b/i;

  function nearestDirection(lines, i) {
    for (let d = 0; d <= 12; d++) {
      const candidates = d === 0 ? [i] : [i - d, i + d];
      for (const j of candidates) {
        if (j < 0 || j >= lines.length) continue;
        const w = lines[j] || '';
        if (w.length > 2000) continue;
        const isIn = TF_IN_MARK.test(w);
        const isOut = TF_OUT_MARK.test(w);
        if (isIn && !isOut) return 'in';
        if (isOut && !isIn) return 'out';
      }
    }
    return null;
  }

  function scanOpenIngress(f, wantMgmtPort) {
    const lines = (f && Array.isArray(f.lines)) ? f.lines : [];
    const out = [];
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i] || '';
      if (l.length > 2000) continue;
      const srcOpen = TF_OPEN_SRC.test(l);
      const cidrOpen = !srcOpen && TF_OPEN_CIDR.test(l);
      if (!srcOpen && !cidrOpen) continue;
      const dir = nearestDirection(lines, i);
      if (srcOpen) { if (dir === 'out') continue; }      // source_* attributes imply ingress
      else if (dir !== 'in') continue;                    // cidr_blocks needs explicit ingress context
      let mgmt = false;
      for (let j = Math.max(0, i - 10); j <= Math.min(lines.length - 1, i + 10); j++) {
        const w = lines[j] || '';
        if (w.length > 2000) continue;
        if (TF_MGMT_PORT.test(w) || TF_ALL_PORTS.test(w)) { mgmt = true; break; }
      }
      if (mgmt === !!wantMgmtPort) out.push({ line: i + 1, excerpt: l.trim() });
    }
    return out;
  }

  // ---- secret-ish env var name: underscore-delimited segment must be a credential keyword ----
  const SECRET_NAME_RE = /^(?:[A-Za-z0-9_]*_)?(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY)(?:_[A-Za-z0-9_]*)?$/i;
  const BENIGN_VALUE_RE = /^(true|false|yes|no|on|off|none|null|nil|enabled|disabled|required|optional)$/i;

  function maskValue(v) {
    return (v && v.length >= 8) ? (v.slice(0, 4) + '...' + v.slice(-2)) : '[redacted]';
  }

  BT.rules.cloudIac = [

    /* ================= Terraform ================= */
    {
      kind: 'finding', id: 'CLD-001', category: 'cloud', severity: 'high',
      title: 'Security group ingress from 0.0.0.0/0 to management port (SSH/RDP or all ports)',
      cwe: 'CWE-284',
      compliance: ['CIS AWS Foundations Benchmark 5.2/5.3: no world-open ingress to ports 22/3389', CRA_SURFACE],
      filePattern: /\.tf$/i,
      check(f) { return scanOpenIngress(f, true); },
      remediation: 'Remove the 0.0.0.0/0 (or ::/0, "*") source for SSH/RDP. Restrict ingress to known admin CIDRs, or eliminate direct access via a bastion, SSM Session Manager, or Azure Bastion.',
    },
    {
      kind: 'finding', id: 'CLD-002', category: 'cloud', severity: 'medium',
      title: 'Security group ingress open to the world (0.0.0.0/0)',
      cwe: 'CWE-284',
      compliance: ['CIS AWS Foundations Benchmark 5.x: restrict security group ingress', CRA_SURFACE],
      filePattern: /\.tf$/i,
      check(f) { return scanOpenIngress(f, false); },
      remediation: 'Limit the ingress source to the narrowest CIDR set that needs access. If the service must be public (e.g. 443 on a load balancer), document it; otherwise front it with a load balancer, VPN, or zero-trust proxy.',
    },
    {
      kind: 'finding', id: 'CLD-003', category: 'cloud', severity: 'high',
      title: 'S3 bucket ACL set to public-read / public-read-write',
      cwe: 'CWE-732',
      compliance: ['CIS AWS Foundations Benchmark 2.1: block S3 public access', CRA_ACCESS],
      filePattern: /\.tf$/i,
      pattern: /^\s*acl\s*=\s*"public-read(-write)?"/i,
      remediation: 'Remove the public ACL, enable aws_s3_bucket_public_access_block with all four flags true, and serve public assets through CloudFront with an origin access control instead.',
    },
    {
      kind: 'finding', id: 'CLD-004', category: 'cloud', severity: 'high',
      title: 'Database / cluster declared publicly accessible',
      cwe: 'CWE-668',
      compliance: ['CIS AWS Foundations Benchmark 2.3.3: RDS not publicly accessible', CRA_SURFACE],
      filePattern: /\.tf$/i,
      pattern: /^\s*publicly_accessible\s*=\s*true\b/i,
      remediation: 'Set publicly_accessible = false and place the database in private subnets. Reach it via a VPN, bastion, or application tier. Databases exposed to the internet are scanned and brute-forced within minutes.',
    },
    {
      kind: 'finding', id: 'CLD-005', category: 'cloud', severity: 'medium',
      title: 'Encryption at rest explicitly disabled in Terraform resource',
      cwe: 'CWE-311',
      compliance: ['CIS AWS Foundations Benchmark 2.3.1: encrypt storage at rest', CRA_CONF],
      filePattern: /\.tf$/i,
      pattern: /^\s*(storage_encrypted|encrypted|encrypt)\s*=\s*false\b/i,
      remediation: 'Set encrypted/storage_encrypted = true (supply a customer-managed KMS key where supported). For S3 backends, set encrypt = true so Terraform state is encrypted at rest.',
    },
    {
      kind: 'finding', id: 'CLD-006', category: 'cloud', severity: 'critical',
      title: 'Cloud provider credentials hardcoded in Terraform configuration',
      cwe: 'CWE-798', redact: true,
      compliance: [CRA_ACCESS, 'FIPS 140-3 / NIST SP 800-57: key management'],
      filePattern: /\.tf$/i,
      pattern: /^\s*(access_key|secret_key|client_secret)\s*=\s*"(?!\$\{)[A-Za-z0-9/+=_.-]{12,}"/i,
      remediation: 'Revoke and rotate this credential immediately, then purge it from git history. Authenticate providers via environment variables, instance/workload identity (IAM roles, OIDC, managed identities), or a secrets manager. Never use literals in .tf files.',
    },
    {
      kind: 'finding', id: 'CLD-007', category: 'cloud', severity: 'high',
      title: 'IAM policy grants Action "*" on Resource "*" (full administrative access)',
      cwe: 'CWE-269',
      compliance: ['CIS AWS Foundations Benchmark 1.16: no full "*:*" administrative policies', CRA_ACCESS],
      filePattern: /\.(tf|json|ya?ml|template)$/i,
      multiline: true,
      pattern: /["']?Action["']?\s*:\s*\[?\s*["']\*["'][\s\S]{0,400}?["']?Resource["']?\s*:\s*\[?\s*["']\*["']|["']?Resource["']?\s*:\s*\[?\s*["']\*["'][\s\S]{0,400}?["']?Action["']?\s*:\s*\[?\s*["']\*["']|\bactions\s*=\s*\[\s*["']\*["'],?\s*\][\s\S]{0,400}?\bresources\s*=\s*\[\s*["']\*["'],?\s*\]/,
      remediation: 'Replace the wildcard policy with least-privilege statements: enumerate the specific actions the workload needs and scope Resource to explicit ARNs. Use IAM Access Analyzer policy generation to right-size from actual usage.',
    },
    {
      kind: 'finding', id: 'CLD-008', category: 'cloud', severity: 'critical',
      title: 'Terraform state file committed to repository',
      cwe: 'CWE-312',
      compliance: [CRA_ACCESS, 'HashiCorp Terraform state security guidance: state contains secrets in plaintext'],
      repoCheck(ctx) {
        const hits = (ctx && ctx.helpers && ctx.helpers.find(/\.tfstate(\.backup)?$/i)) || [];
        return hits.map(p => ({ path: p, message: 'Terraform state committed: ' + p + '. State stores every resource attribute (passwords, keys, connection strings) in plaintext' }));
      },
      remediation: 'Remove all .tfstate files, purge them from git history (git filter-repo), and rotate every secret the state contained. Configure a remote backend (S3 + encryption + locking, Terraform Cloud, azurerm, gcs) and add *.tfstate* to .gitignore.',
    },

    /* ================= Dockerfile ================= */
    {
      kind: 'finding', id: 'CLD-010', category: 'cloud', severity: 'medium',
      title: 'Base image uses :latest tag or no tag',
      cwe: 'CWE-1357',
      compliance: ['CIS Docker Benchmark 4.2: use trusted base images with pinned versions', CRA_INTEG],
      filePattern: DOCKERFILE_RE,
      check(f) {
        const out = [];
        const lines = (f && Array.isArray(f.lines)) ? f.lines : [];
        const aliases = new Set();
        for (let i = 0; i < lines.length; i++) {
          const m = /^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?/i.exec(lines[i] || '');
          if (!m) continue;
          const ref = m[1];
          if (m[2]) aliases.add(m[2].toLowerCase());
          if (aliases.has(ref.toLowerCase())) continue;          // multi-stage reference
          if (/^scratch$/i.test(ref) || ref.indexOf('$') >= 0) continue;
          if (/@sha256:[0-9a-f]{64}/i.test(ref)) continue;       // digest-pinned
          const ci = ref.lastIndexOf(':');
          if (ci <= ref.lastIndexOf('/')) {
            out.push({ line: i + 1, excerpt: (lines[i] || '').trim(), message: 'Base image "' + ref + '" has no tag (implicitly :latest)' });
          } else if (/:latest$/i.test(ref)) {
            out.push({ line: i + 1, excerpt: (lines[i] || '').trim(), message: 'Base image "' + ref + '" uses the mutable :latest tag' });
          }
        }
        return out;
      },
      remediation: 'Pin the base image to a specific version tag, and preferably to an immutable digest (FROM image:1.2.3@sha256:...). :latest makes builds non-reproducible and silently pulls in unvetted changes.',
    },
    {
      kind: 'finding', id: 'CLD-011', category: 'cloud', severity: 'medium',
      title: 'Container runs as root (no USER instruction in Dockerfile)',
      cwe: 'CWE-250',
      compliance: ['CIS Docker Benchmark 4.1: create a non-root user for the container', CRA_SURFACE],
      filePattern: DOCKERFILE_RE,
      check(f) {
        const c = (f && typeof f.content === 'string') ? f.content : '';
        if (!/^\s*FROM\s+\S+/im.test(c)) return [];
        const lines = Array.isArray(f.lines) ? f.lines : [];
        let lastUser = null, lastUserLine = 0, lastFromLine = 1;
        for (let i = 0; i < lines.length; i++) {
          const l = lines[i] || '';
          if (/^\s*FROM\s+\S+/i.test(l)) lastFromLine = i + 1;
          const m = /^\s*USER\s+(\S+)/i.exec(l);
          if (m) { lastUser = m[1]; lastUserLine = i + 1; }
        }
        if (lastUser === null) return [{ line: lastFromLine, message: 'No USER instruction, so the container process runs as root' }];
        if (/^(root|0)(:|$)/i.test(lastUser)) return [{ line: lastUserLine, message: 'Final USER instruction switches back to root' }];
        return [];
      },
      remediation: 'Create a dedicated unprivileged account (RUN adduser ...) and add a final "USER <name>" instruction. Root in a container becomes root on the host after many container-escape primitives.',
    },
    {
      kind: 'finding', id: 'CLD-012', category: 'cloud', severity: 'high',
      title: 'Remote script piped directly into a shell (curl | sh)',
      cwe: 'CWE-494',
      compliance: [CRA_INTEG, 'NIST SSDF PW.4: verify acquired software integrity'],
      filePattern: DOCKERFILE_RE,
      pattern: /\b(curl|wget)\b[^|;&)]{0,200}\|\s*(sudo\s+)?(ba|da|z)?sh\b/i,
      remediation: 'Download the script to a file, verify its checksum or signature against a pinned value, then execute it. Piping a URL into a shell executes whatever the server (or a MITM) returns, with no integrity check and no audit trail.',
    },
    {
      kind: 'finding', id: 'CLD-013', category: 'cloud', severity: 'low',
      title: 'ADD used to fetch a remote URL in Dockerfile',
      cwe: 'CWE-494',
      compliance: ['CIS Docker Benchmark 4.9: use COPY instead of ADD', CRA_INTEG],
      filePattern: DOCKERFILE_RE,
      pattern: /^\s*ADD\b[^#\n]{0,100}\bhttps?:\/\//i,
      remediation: 'Replace ADD <url> with a RUN curl/wget step that verifies a pinned SHA-256 checksum before use (or use ADD --checksum=sha256:... on BuildKit). Remote ADD fetches content with no integrity verification.',
    },
    {
      kind: 'finding', id: 'CLD-014', category: 'cloud', severity: 'high',
      title: 'Secret baked into image via ENV/ARG in Dockerfile',
      cwe: 'CWE-798', redact: true,
      compliance: ['CIS Docker Benchmark 4.10: do not store secrets in Dockerfiles', CRA_ACCESS],
      filePattern: DOCKERFILE_RE,
      pattern: /^\s*(ENV|ARG)\s+(?:[A-Za-z0-9_]*_)?(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY)(?:_[A-Za-z0-9_]*)?\s*[= ]\s*["']?(?!\$|\/)[^\s"']{6,}/i,
      remediation: 'Remove the literal value and rotate it. ENV and ARG values persist in image layers and `docker history`. Inject secrets at runtime (orchestrator secrets, mounted files) or at build time with BuildKit `RUN --mount=type=secret`.',
    },
    {
      kind: 'finding', id: 'CLD-015', category: 'cloud', severity: 'low',
      title: 'SSH port (22) exposed by container image',
      compliance: ['CIS Docker Benchmark 5.6: do not run SSH within containers', CRA_SURFACE],
      filePattern: DOCKERFILE_RE,
      pattern: /^\s*EXPOSE\b[^#]*\b22(\/tcp)?\b/i,
      remediation: 'Remove EXPOSE 22 and the SSH daemon. Use `docker exec` / `kubectl exec` for debugging; an in-container sshd adds a credentialed network service and a second patching surface.',
    },
    {
      kind: 'finding', id: 'CLD-016', category: 'cloud', severity: 'low',
      title: 'World-writable permissions (chmod 777) set in Dockerfile',
      cwe: 'CWE-732',
      compliance: [CRA_ACCESS],
      filePattern: DOCKERFILE_RE,
      pattern: /\bchmod\b[^&|;#]{0,40}\b0?777\b/,
      remediation: 'Grant the minimum mode needed (e.g. 755 for executables, 640 for config) and chown files to the runtime user instead of opening them to everyone. 777 lets any compromised process modify binaries and config.',
    },

    /* ================= Kubernetes manifests ================= */
    {
      kind: 'finding', id: 'CLD-020', category: 'cloud', severity: 'high',
      title: 'Kubernetes container runs privileged',
      cwe: 'CWE-250',
      compliance: ['CIS Kubernetes Benchmark 5.2.1: minimize admission of privileged containers', CRA_SURFACE],
      filePattern: /\.ya?ml$/i,
      check(f) { return k8sScan(f, /^\s*(-\s*)?privileged:\s*["']?true\b/i); },
      remediation: 'Remove privileged: true. It disables all isolation and gives the container full access to host devices. Grant only the specific capabilities required, or use a device plugin for hardware access.',
    },
    {
      kind: 'finding', id: 'CLD-021', category: 'cloud', severity: 'high',
      title: 'Pod shares host namespace (hostNetwork/hostPID/hostIPC)',
      cwe: 'CWE-653',
      compliance: ['CIS Kubernetes Benchmark 5.2.2-5.2.4: minimize host namespace sharing', CRA_SURFACE],
      filePattern: /\.ya?ml$/i,
      check(f) { return k8sScan(f, /^\s*(hostNetwork|hostPID|hostIPC):\s*["']?true\b/); },
      remediation: 'Remove hostNetwork/hostPID/hostIPC unless the workload is a node-level agent that genuinely requires it. Host namespaces let the pod sniff node traffic, inspect host processes, and bypass network policy.',
    },
    {
      kind: 'finding', id: 'CLD-022', category: 'cloud', severity: 'critical',
      title: 'Container runtime socket (docker.sock) mounted into pod',
      cwe: 'CWE-668',
      compliance: ['CIS Docker Benchmark 5.31: do not mount the Docker socket inside containers', CRA_ACCESS],
      filePattern: /\.ya?ml$/i,
      check(f) { return k8sScan(f, /^\s*(-\s*)?path:\s*["']?\/(var\/)?run\/(docker\.sock|containerd\/containerd\.sock|crio\/crio\.sock)\b/i); },
      remediation: 'Remove the runtime-socket hostPath. Any process in the pod can start a privileged container and take over the node (root-equivalent escape). For image builds use rootless tools (kaniko, buildkit rootless); for monitoring use the kubelet/CRI APIs.',
    },
    {
      kind: 'finding', id: 'CLD-023', category: 'cloud', severity: 'medium',
      title: 'Kubernetes container explicitly runs as UID 0 (runAsUser: 0)',
      cwe: 'CWE-250',
      compliance: ['CIS Kubernetes Benchmark 5.2.6: minimize admission of root containers', CRA_SURFACE],
      filePattern: /\.ya?ml$/i,
      check(f) { return k8sScan(f, /^\s*runAsUser:\s*["']?0\s*["']?\s*$/); },
      remediation: 'Set runAsUser to a non-zero UID and runAsNonRoot: true in the securityContext. Build the image so the application owns its files and does not need root.',
    },
    {
      kind: 'finding', id: 'CLD-024', category: 'cloud', severity: 'medium',
      title: 'allowPrivilegeEscalation enabled in pod securityContext',
      cwe: 'CWE-269',
      compliance: ['CIS Kubernetes Benchmark 5.2.5: minimize containers allowing privilege escalation', CRA_SURFACE],
      filePattern: /\.ya?ml$/i,
      check(f) { return k8sScan(f, /^\s*allowPrivilegeEscalation:\s*["']?true\b/); },
      remediation: 'Set allowPrivilegeEscalation: false so setuid binaries and file capabilities cannot raise privileges beyond the parent process. Pair with runAsNonRoot and a dropped capability set.',
    },
    {
      kind: 'finding', id: 'CLD-025', category: 'cloud', severity: 'high',
      title: 'Dangerous Linux capability added to container (SYS_ADMIN/NET_ADMIN/ALL)',
      cwe: 'CWE-250',
      compliance: ['CIS Kubernetes Benchmark 5.2.8: minimize containers with added capabilities', CRA_SURFACE],
      filePattern: /\.ya?ml$/i,
      check(f) {
        if (!isK8sWorkload(f)) return [];
        const out = [];
        const lines = Array.isArray(f.lines) ? f.lines : [];
        const dangerous = /^(CAP_)?(SYS_ADMIN|NET_ADMIN|SYS_PTRACE|SYS_MODULE|DAC_OVERRIDE|ALL)$/i;
        let addIndent = -1;
        for (let i = 0; i < lines.length; i++) {
          const l = lines[i] || '';
          if (l.length > 2000) continue;
          const inline = /^\s*add:\s*\[([^\]]{0,200})\]/.exec(l);
          if (inline) {
            const caps = inline[1].split(',').map(s => s.trim().replace(/^["']|["']$/g, ''));
            if (caps.some(c => dangerous.test(c))) out.push({ line: i + 1, excerpt: l.trim() });
            addIndent = -1;
            continue;
          }
          if (/^\s*add:\s*$/.test(l)) { addIndent = l.search(/\S/); continue; }
          if (addIndent >= 0) {
            const m = /^(\s*)-\s*["']?([A-Za-z_]+)["']?\s*$/.exec(l);
            if (m && m[1].length >= addIndent) {
              if (dangerous.test(m[2])) out.push({ line: i + 1, excerpt: l.trim() });
              continue;
            }
            if (l.trim() === '') continue;
            addIndent = -1;
          }
        }
        return out;
      },
      remediation: 'Drop ALL capabilities and add back only the minimal, harmless set the workload needs (e.g. NET_BIND_SERVICE). CAP_SYS_ADMIN is root-equivalent and NET_ADMIN allows traffic interception across the node netns.',
    },
    {
      kind: 'finding', id: 'CLD-026', category: 'cloud', severity: 'low',
      title: 'Kubernetes workload image uses :latest tag',
      cwe: 'CWE-1357',
      compliance: ['Kubernetes Configuration Best Practices: avoid :latest in production', CRA_INTEG],
      filePattern: /\.ya?ml$/i,
      check(f) { return k8sScan(f, /^\s*(-\s*)?image:\s*["']?[^\s"']+:latest["']?\s*$/i); },
      remediation: 'Pin images to immutable version tags or digests. :latest makes rollbacks ambiguous, breaks reproducibility, and combined with imagePullPolicy can run different code on different nodes.',
    },
    {
      kind: 'finding', id: 'CLD-027', category: 'cloud', severity: 'medium',
      title: 'Literal credential in Kubernetes env name/value pair',
      cwe: 'CWE-798',
      compliance: [CRA_ACCESS, 'CIS Kubernetes Benchmark 5.4.1: prefer secrets as files / secret objects'],
      filePattern: /\.ya?ml$/i,
      check(f) {
        if (!isK8sWorkload(f)) return [];
        const out = [];
        const lines = Array.isArray(f.lines) ? f.lines : [];
        for (let i = 0; i + 1 < lines.length; i++) {
          const nm = /^\s*-?\s*name:\s*["']?([A-Za-z0-9_.-]+)["']?\s*$/.exec(lines[i] || '');
          if (!nm || !SECRET_NAME_RE.test(nm[1])) continue;
          const vm = /^\s*value:\s*["']?(?!\$\(|\{\{)([^\s"']{6,})/.exec(lines[i + 1] || '');
          if (!vm) continue;
          const raw = vm[1];
          if (raw[0] === '/' || BENIGN_VALUE_RE.test(raw)) continue;
          out.push({
            line: i + 2,
            excerpt: (lines[i + 1] || '').trim().split(raw).join(maskValue(raw)),
            message: 'Environment variable "' + nm[1] + '" carries a literal credential in the manifest',
          });
        }
        return out;
      },
      remediation: 'Move the value into a Kubernetes Secret (or external secret store via ExternalSecrets/CSI driver) and reference it with valueFrom.secretKeyRef. Rotate the exposed value. Manifests are widely readable and live in git history.',
    },

    /* ================= docker-compose ================= */
    {
      kind: 'finding', id: 'CLD-030', category: 'cloud', severity: 'high',
      title: 'docker-compose service runs privileged',
      cwe: 'CWE-250',
      compliance: ['CIS Docker Benchmark 5.4: do not use privileged containers', CRA_SURFACE],
      filePattern: COMPOSE_RE,
      pattern: /^\s*privileged:\s*["']?true\b/i,
      remediation: 'Remove privileged: true. If the service needs a device or capability, grant it specifically with `devices:` or `cap_add:` (minimal set) instead of disabling all isolation.',
    },
    {
      kind: 'finding', id: 'CLD-031', category: 'cloud', severity: 'medium',
      title: 'docker-compose service uses host networking',
      cwe: 'CWE-653',
      compliance: ['CIS Docker Benchmark 5.9: do not share the host network namespace', CRA_SURFACE],
      filePattern: COMPOSE_RE,
      pattern: /^\s*network_mode:\s*["']?host["']?\s*$/i,
      remediation: 'Use the default bridge network and publish only required ports with `ports:`. network_mode: host removes network isolation, exposes every listening port on the host, and bypasses inter-container firewalling.',
    },
    {
      kind: 'finding', id: 'CLD-032', category: 'cloud', severity: 'medium',
      title: 'Literal credential in docker-compose environment',
      cwe: 'CWE-798', redact: true,
      compliance: [CRA_ACCESS, 'CIS Docker Benchmark 4.10: do not store secrets in container config'],
      filePattern: COMPOSE_RE,
      pattern: /^\s*-?\s*["']?(?:[A-Za-z0-9_]*_)?(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY)(?:_[A-Za-z0-9_]*)?["']?\s*[=:]\s*["']?(?!\$|\{\{|\/)[^\s"']{6,}/i,
      remediation: 'Replace the literal with an env-file reference, variable substitution (${VAR}), or compose `secrets:`. Rotate the exposed value. Compose files are routinely committed and shared.',
    },
    {
      kind: 'finding', id: 'CLD-033', category: 'cloud', severity: 'high',
      title: 'Docker socket bind-mounted into compose service',
      cwe: 'CWE-668',
      compliance: ['CIS Docker Benchmark 5.31: do not mount the Docker socket inside containers', CRA_ACCESS],
      filePattern: COMPOSE_RE,
      pattern: /^\s*-\s*["']?\/(var\/)?run\/docker\.sock(:|["']|\s|$)/,
      remediation: 'Remove the /var/run/docker.sock mount. It grants root-equivalent control of the host to the container. If the service must observe containers, use a read-only proxy (e.g. docker-socket-proxy) with a minimal API allowlist.',
    },

    /* ================= GitHub Actions ================= */
    {
      kind: 'finding', id: 'CLD-040', category: 'cloud', severity: 'high',
      title: 'pull_request_target workflow checks out untrusted PR head ("pwn request")',
      cwe: 'CWE-94',
      compliance: ['GitHub Actions security hardening: pull_request_target with explicit checkout', 'NIST SSDF PO.3: secure build environment'],
      filePattern: WORKFLOW_RE,
      check(f) {
        const c = (f && typeof f.content === 'string') ? f.content : '';
        if (!/\bpull_request_target\b/.test(c)) return [];
        const out = [];
        const lines = Array.isArray(f.lines) ? f.lines : [];
        const re = /\bref:\s*["']?\$\{\{\s*(github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref)\s*\}\}/;
        for (let i = 0; i < lines.length; i++) {
          const l = lines[i] || '';
          if (l.length > 2000) continue;
          if (re.test(l)) out.push({ line: i + 1, excerpt: l.trim(), message: 'Workflow triggers on pull_request_target (runs with repo secrets) and checks out the attacker-controlled PR head' });
        }
        return out;
      },
      remediation: 'Never combine pull_request_target with a checkout of the PR head: fork code then runs with write tokens and secrets. Use the plain pull_request trigger, or split into an unprivileged build plus a privileged workflow_run step that only consumes artifacts.',
    },
    {
      kind: 'finding', id: 'CLD-041', category: 'cloud', severity: 'high',
      title: 'GitHub Actions script injection via ${{ github.event... }} in run block',
      cwe: 'CWE-78',
      compliance: ['GitHub Actions security hardening: script injection', 'OWASP Top 10 CI/CD CICD-SEC-4'],
      filePattern: WORKFLOW_RE,
      check(f) {
        const out = [];
        const lines = (f && Array.isArray(f.lines)) ? f.lines : [];
        const DANGER = /\$\{\{\s*(github\.head_ref|github\.event\.(issue\.(title|body)|pull_request\.(title|body)|pull_request\.head\.(ref|label)|comment\.body|review\.body|review_comment\.body|discussion\.(title|body)|head_commit\.(message|author\.(name|email))|commits\[[^\]]{0,10}\]\.(message|author\.(name|email))))\s*\}\}/;
        let runIndent = -1;
        for (let i = 0; i < lines.length; i++) {
          const l = lines[i] || '';
          if (l.length > 2000) continue;
          const rm = /^(\s*)(-\s+)?(run|script):\s*(.*)$/.exec(l);
          if (rm) {
            runIndent = rm[1].length + (rm[2] ? rm[2].length : 0);
            if (rm[4] && DANGER.test(rm[4])) out.push({ line: i + 1, excerpt: l.trim() });
            continue;
          }
          if (runIndent >= 0) {
            if (l.trim() === '') continue;
            const ind = l.search(/\S/);
            if (ind <= runIndent) { runIndent = -1; continue; }
            if (DANGER.test(l)) out.push({ line: i + 1, excerpt: l.trim() });
          }
        }
        return out;
      },
      remediation: 'Never interpolate attacker-controlled event fields (PR/issue title, body, branch name, commit message) directly into run: scripts. The ${{ }} syntax expands before the shell runs, allowing command injection. Pass the value through an env: variable and reference it as "$VAR" instead.',
    },
    {
      kind: 'finding', id: 'CLD-042', category: 'cloud', severity: 'low',
      title: 'Third-party GitHub Action not pinned to a commit SHA',
      cwe: 'CWE-829',
      compliance: ['OpenSSF Scorecard: Pinned-Dependencies', 'NIST SSDF PO.3'],
      filePattern: WORKFLOW_RE,
      check(f) {
        const out = [];
        const lines = (f && Array.isArray(f.lines)) ? f.lines : [];
        for (let i = 0; i < lines.length; i++) {
          const m = /^\s*-?\s*uses:\s*["']?([^\s"'#]+)/.exec(lines[i] || '');
          if (!m) continue;
          const ref = m[1];
          if (/^(\.\/|docker:\/\/)/.test(ref)) continue;
          const at = ref.indexOf('@');
          const repo = at > 0 ? ref.slice(0, at) : ref;
          const ver = at > 0 ? ref.slice(at + 1) : '';
          const owner = repo.split('/')[0].toLowerCase();
          if (owner === 'actions' || owner === 'github') continue;
          if (/^[0-9a-f]{40}$/i.test(ver)) continue;
          out.push({ line: i + 1, excerpt: (lines[i] || '').trim(), message: 'Action "' + repo + '" referenced by mutable ref "' + (ver || '(none)') + '" instead of a commit SHA' });
        }
        return out;
      },
      remediation: 'Pin third-party actions to a full 40-character commit SHA (uses: owner/repo@<sha> # vX.Y.Z). Tags and branches are mutable, so a compromised action repo can silently replace the code your pipeline runs with your secrets (cf. the tj-actions/changed-files incident).',
    },
    {
      kind: 'finding', id: 'CLD-043', category: 'cloud', severity: 'medium',
      title: 'Workflow targets self-hosted runners',
      compliance: ['GitHub Actions security hardening: self-hosted runner risks', CRA_SURFACE],
      filePattern: WORKFLOW_RE,
      pattern: /^\s*runs-on:\s*[^\n#]*\bself-hosted\b/i,
      remediation: 'On public repositories, fork PRs can execute arbitrary code on your self-hosted runner, so treat it as compromised infrastructure. Use ephemeral, isolated runners, require approval for outside-collaborator workflows, and never reuse runners across trust boundaries.',
    },
    {
      kind: 'finding', id: 'CLD-044', category: 'cloud', severity: 'high',
      title: 'Deprecated ACTIONS_ALLOW_UNSECURE_COMMANDS enabled',
      cwe: 'CWE-77',
      compliance: ['GitHub security advisory: set-env/add-path command injection (CVE-2020-15228)'],
      filePattern: WORKFLOW_RE,
      pattern: /\bACTIONS_ALLOW_UNSECURE_COMMANDS\b\s*:\s*["']?true\b/i,
      remediation: 'Remove ACTIONS_ALLOW_UNSECURE_COMMANDS. It re-enables the deprecated set-env/add-path workflow commands, letting any logged output inject environment variables into later steps (CVE-2020-15228). Use $GITHUB_ENV and $GITHUB_PATH files instead.',
    },

    /* ================= Server configuration (nginx) ================= */
    {
      kind: 'finding', id: 'CLD-050', category: 'cloud', severity: 'medium',
      title: 'Legacy TLS/SSL protocol enabled in nginx configuration',
      cwe: 'CWE-327',
      compliance: ['NIST SP 800-52r2: TLS 1.2 minimum', CRA_CONF],
      filePattern: NGINX_RE,
      pattern: /^\s*ssl_protocols\b[^;#]*\b(SSLv2|SSLv3|TLSv1(\.1)?(?![.\d]))/,
      remediation: 'Set `ssl_protocols TLSv1.2 TLSv1.3;`. TLS 1.0/1.1 and SSLv3 are formally deprecated (RFC 8996) and vulnerable to downgrade and padding-oracle attacks (POODLE, BEAST).',
    },
    {
      kind: 'finding', id: 'CLD-051', category: 'cloud', severity: 'low',
      title: 'nginx directory listing enabled (autoindex on)',
      cwe: 'CWE-548',
      compliance: ['OWASP ASVS 14.3.4', CRA_SURFACE],
      filePattern: NGINX_RE,
      pattern: /^\s*autoindex\s+on\s*;/i,
      remediation: 'Set `autoindex off;` (the default) unless the location intentionally serves a file index. Directory listings expose backups, temp files, and internal structure to attackers.',
    },
    {
      kind: 'finding', id: 'CLD-052', category: 'cloud', severity: 'low',
      title: 'nginx version disclosure enabled (server_tokens on)',
      cwe: 'CWE-200',
      compliance: ['OWASP ASVS 14.3.3', CRA_SURFACE],
      filePattern: NGINX_RE,
      pattern: /^\s*server_tokens\s+on\s*;/i,
      remediation: 'Set `server_tokens off;` so error pages and the Server header stop advertising the exact nginx version, which lets attackers match known CVEs to your deployment.',
    },

    /* ================= Criteria ================= */
    {
      kind: 'criterion', id: 'CLD-C01', category: 'cloud', weight: 3,
      label: 'IaC security scanning integrated in CI (checkov/tfsec/trivy/terrascan/KICS)',
      reference: 'NIST SSDF PW.8 / CRA (EU) 2024/2847 Annex I Part II(3): effective and regular tests',
      evaluate(ctx) {
        const h = ctx.helpers;
        const hasIac = h.find(/\.tf$/i).length > 0 || h.find(DOCKERFILE_RE).length > 0 ||
          h.find(COMPOSE_RE).length > 0 || h.anyContent(K8S_KIND_RE, /\.ya?ml$/i);
        if (!hasIac) return { status: 'na', evidence: 'No Terraform, container, or Kubernetes IaC files detected.' };
        const ci = h.anyContent(/\b(checkov|tfsec|terrascan|kics|snyk\s+iac|trivy\s+(config|fs|iac)|aquasecurity\/trivy-action|bridgecrewio\/checkov-action)\b/i,
          /\.github\/workflows\/[^/]+\.ya?ml$|(^|\/)\.gitlab-ci\.ya?ml$|(^|\/)\.pre-commit-config\.yaml$|(^|\/)Jenkinsfile/i);
        const cfg = h.find(/(^|\/)(\.checkov\.ya?ml|checkov\.ya?ml|\.tfsec\.|tfsec\.ya?ml|terrascan\.toml|kics\.config)/i).length > 0;
        if (ci || cfg) return { status: 'pass', evidence: 'IaC scanning tooling detected in CI/pre-commit configuration.' };
        return { status: 'fail', evidence: 'IaC files present but no checkov/tfsec/trivy/terrascan/KICS step found in CI.', recommendation: 'Add an IaC scanner (e.g. checkov or trivy config) to the pipeline so misconfigurations are caught before deployment.' };
      },
    },
    {
      kind: 'criterion', id: 'CLD-C02', category: 'cloud', weight: 3,
      label: 'Container image vulnerability scanning in CI',
      reference: 'CIS Docker Benchmark 4.4: scan and rebuild images / CRA Annex I Part II(2)',
      evaluate(ctx) {
        const h = ctx.helpers;
        const hasContainers = h.find(DOCKERFILE_RE).length > 0 || h.find(COMPOSE_RE).length > 0 ||
          h.anyContent(K8S_KIND_RE, /\.ya?ml$/i);
        if (!hasContainers) return { status: 'na', evidence: 'No container build or deployment files detected.' };
        const scan = h.anyContent(/\b(trivy|grype|anchore|clair|docker\s+scout|snyk\s+container|aquasecurity\/trivy-action|anchore\/scan-action)\b/i,
          /\.github\/workflows\/[^/]+\.ya?ml$|(^|\/)\.gitlab-ci\.ya?ml$|(^|\/)Jenkinsfile/i);
        if (scan) return { status: 'pass', evidence: 'Container image scanning step detected in CI.' };
        return { status: 'fail', evidence: 'Container images are built but no image scanner (trivy/grype/snyk/scout) runs in CI.', recommendation: 'Scan built images in CI (e.g. trivy image, grype) and fail the build on fixable critical/high CVEs.' };
      },
    },
    {
      kind: 'criterion', id: 'CLD-C03', category: 'cloud', weight: 3,
      label: 'Terraform state kept in a remote backend, not in the repository',
      reference: 'CWE-312 / CRA (EU) 2024/2847 Annex I Part I(2)(d): state contains plaintext secrets',
      evaluate(ctx) {
        const h = ctx.helpers;
        const tf = h.find(/\.tf$/i);
        const state = h.find(/\.tfstate(\.backup)?$/i);
        if (!tf.length && !state.length) return { status: 'na', evidence: 'No Terraform configuration detected.' };
        if (state.length) return { status: 'fail', evidence: 'Terraform state committed to the repository: ' + state[0], recommendation: 'Remove and purge .tfstate from history, rotate every secret it contains, and configure a remote backend (S3+KMS, azurerm, gcs, Terraform Cloud).' };
        const backend = h.anyContent(/\bbackend\s+"(s3|azurerm|gcs|remote|http|consul|pg|kubernetes|oss|cos)"/, /\.tf$/i) ||
          h.anyContent(/^\s*cloud\s*\{/, /\.tf$/i);
        if (backend) return { status: 'pass', evidence: 'Remote state backend configured in Terraform.' };
        return { status: 'partial', evidence: 'Terraform present but no remote backend block found (state is local).', recommendation: 'Configure a remote backend with encryption and locking; local state files leak secrets and break team workflows.' };
      },
    },
    {
      kind: 'criterion', id: 'CLD-C04', category: 'cloud', weight: 2,
      label: 'Container base images pinned by digest',
      reference: 'CIS Docker Benchmark 4.2 / OpenSSF Scorecard: Pinned-Dependencies',
      evaluate(ctx) {
        const h = ctx.helpers;
        const hits = h.grep(/^\s*FROM\s+\S+/i, { paths: DOCKERFILE_RE, max: 100 });
        if (!hits.length) return { status: 'na', evidence: 'No Dockerfile FROM instructions found among scanned files.' };
        const aliases = new Set();
        for (const hit of hits) {
          const a = /\bAS\s+(\S+)\s*$/i.exec(hit.text || '');
          if (a) aliases.add(a[1].toLowerCase());
        }
        let digest = 0, tagged = 0, floating = 0;
        for (const hit of hits) {
          const m = /^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)/i.exec(hit.text || '');
          if (!m) continue;
          const ref = m[1];
          if (aliases.has(ref.toLowerCase()) || /^scratch$/i.test(ref) || ref.indexOf('$') >= 0) continue;
          if (/@sha256:[0-9a-f]{64}/i.test(ref)) { digest++; continue; }
          const ci = ref.lastIndexOf(':');
          if (ci > ref.lastIndexOf('/') && !/:latest$/i.test(ref)) tagged++;
          else floating++;
        }
        const total = digest + tagged + floating;
        if (!total) return { status: 'na', evidence: 'Only multi-stage aliases or build-arg image references found.' };
        if (floating) return { status: 'fail', evidence: floating + ' of ' + total + ' base image reference(s) use :latest or no tag.', recommendation: 'Pin base images to a digest (FROM image:tag@sha256:...) for reproducible, tamper-evident builds.' };
        if (digest === total) return { status: 'pass', evidence: 'All ' + total + ' base image reference(s) pinned by sha256 digest.' };
        return { status: 'partial', evidence: digest + '/' + total + ' base images digest-pinned; the rest use mutable version tags.', recommendation: 'Move tag-pinned images to digest pinning. Registry tags can be re-pointed without notice.' };
      },
    },
    {
      kind: 'criterion', id: 'CLD-C05', category: 'cloud', weight: 2,
      label: 'Third-party GitHub Actions pinned to commit SHAs',
      reference: 'OpenSSF Scorecard: Pinned-Dependencies / NIST SSDF PO.3',
      evaluate(ctx) {
        const h = ctx.helpers;
        if (!h.find(/(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i).length) return { status: 'na', evidence: 'No GitHub Actions workflows in the repository.' };
        const uses = h.grep(/^\s*-?\s*uses:\s*["']?[^\s"'#]+/i, { paths: WORKFLOW_RE, max: 200 });
        let third = 0, pinned = 0;
        for (const u of uses) {
          const m = /uses:\s*["']?([^\s"'#]+)/i.exec(u.text || '');
          if (!m) continue;
          const ref = m[1];
          if (/^(\.\/|docker:\/\/)/.test(ref)) continue;
          const at = ref.indexOf('@');
          const owner = ref.split('/')[0].toLowerCase();
          if (owner === 'actions' || owner === 'github') continue;
          third++;
          if (at > 0 && /^[0-9a-f]{40}$/i.test(ref.slice(at + 1))) pinned++;
        }
        if (!third) return { status: 'pass', evidence: 'Workflows use only first-party (actions/*) or local actions.' };
        if (pinned === third) return { status: 'pass', evidence: 'All ' + third + ' third-party action reference(s) pinned to commit SHAs.' };
        if (pinned > 0) return { status: 'partial', evidence: pinned + '/' + third + ' third-party action references SHA-pinned.', recommendation: 'Pin the remaining actions to full commit SHAs with a version comment.' };
        return { status: 'fail', evidence: 'None of the ' + third + ' third-party action reference(s) are SHA-pinned.', recommendation: 'Pin third-party actions to 40-character commit SHAs to prevent tag-rewrite supply-chain attacks.' };
      },
    },
    {
      kind: 'criterion', id: 'CLD-C06', category: 'cloud', weight: 2,
      label: 'TLS enforced at the ingress / load-balancer / web-server layer',
      reference: 'CRA (EU) 2024/2847 Annex I Part I(2)(e): encryption in transit / NIST SP 800-52r2',
      evaluate(ctx) {
        const h = ctx.helpers;
        const ingress = [];
        if (h.grep(/^\s*kind:\s*["']?Ingress\b/, { paths: /\.ya?ml$/i, max: 3 }).length) ingress.push('Kubernetes Ingress');
        if (h.grep(/\bresource\s+"(aws_lb_listener|aws_alb_listener|aws_cloudfront_distribution|azurerm_application_gateway|google_compute_target_https?_proxy)"/, { paths: /\.tf$/i, max: 5 }).length) ingress.push('IaC load balancer');
        if (h.grep(/^\s*listen\s+\S+/, { paths: NGINX_RE, max: 5 }).length) ingress.push('nginx server');
        if (!ingress.length) return { status: 'na', evidence: 'No ingress, load-balancer, or web-server configuration detected.' };
        const tls = h.anyContent(/^\s*tls:\s*$|kubernetes\.io\/tls|cert-manager\.io/, /\.ya?ml$/i) ||
          h.anyContent(/\blisten\s[^;#]*\bssl\b|\bssl_certificate\b|return\s+301\s+https/, NGINX_RE) ||
          h.anyContent(/\bprotocol\s*=\s*"HTTPS"|viewer_protocol_policy\s*=\s*"(redirect-to-https|https-only)"|\bssl_policy\s*=|\bcertificate_arn\s*=/, /\.tf$/i);
        if (!tls) return { status: 'fail', evidence: 'Ingress configuration present (' + ingress.join(', ') + ') but no TLS/HTTPS markers found.', recommendation: 'Terminate TLS at the ingress (cert-manager, ACM, ssl_certificate) and redirect all HTTP traffic to HTTPS.' };
        const weak = (Array.isArray(ctx.findings) ? ctx.findings : []).some(x => x && x.ruleId === 'CLD-050');
        if (weak) return { status: 'partial', evidence: 'TLS is configured at the ingress but legacy protocol versions are enabled (see CLD-050).', recommendation: 'Restrict ssl_protocols to TLSv1.2 and TLSv1.3.' };
        return { status: 'pass', evidence: 'TLS termination configured (' + ingress.join(', ') + ').' };
      },
    },
    {
      kind: 'criterion', id: 'CLD-C07', category: 'cloud', weight: 3,
      label: 'IAM policies follow least privilege (no Action:* / Resource:* wildcards)',
      reference: 'CIS AWS Foundations Benchmark 1.16 / CWE-269',
      evaluate(ctx) {
        const h = ctx.helpers;
        const hasIam = h.anyContent(/\baws_iam_(policy|role_policy|user_policy|group_policy)\b|\bgoogle_(project|service_account)_iam\b|\bazurerm_role_(definition|assignment)\b|"Statement"\s*:/, /\.(tf|json)$/i);
        if (!hasIam) return { status: 'na', evidence: 'No IAM policy definitions detected in IaC.' };
        const wild = (Array.isArray(ctx.findings) ? ctx.findings : []).filter(x => x && x.ruleId === 'CLD-007');
        if (wild.length) return { status: 'fail', evidence: wild.length + ' IAM polic' + (wild.length === 1 ? 'y' : 'ies') + ' grant(s) Action "*" on Resource "*" (CLD-007).', recommendation: 'Scope each policy to the specific actions and resource ARNs the workload requires; use IAM Access Analyzer to generate least-privilege policies from access activity.' };
        return { status: 'pass', evidence: 'IAM policies defined in IaC with no full-wildcard Action/Resource grants detected.' };
      },
    },
  ];
})(globalThis);
