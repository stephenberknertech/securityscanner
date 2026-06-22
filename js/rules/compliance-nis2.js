/* Berkner Tech Security Scanner - EU NIS2 Directive readiness rule pack
 *
 * Scope: NIS2 Directive (EU) 2022/2555. This is a governance and risk-management
 * readiness checklist for essential and important entities, evaluated from
 * documentation and code/config evidence. It centers on:
 *   - Art. 21(2)(a)-(j) cybersecurity risk-management measures
 *   - Art. 23 incident reporting timelines (24h / 72h / 1 month to the CSIRT)
 *   - Art. 20 management-body approval and oversight
 * Vulnerability handling, SBOM, dependency automation, CI scanning and release
 * signing are owned by the vulnmgmt pack and are cross-referenced here rather
 * than duplicated. National transposition was due 17 October 2024.
 */
(function (g) {
  'use strict';
  const BT = (g.BTScan = g.BTScan || {});
  BT.rules = BT.rules || {};

  const ART = function (n) { return 'NIS2 Directive (EU) 2022/2555 Art. ' + n; };

  // ---- path scopes -------------------------------------------------------
  // Documentation-format files (README/docs/**/*.md/SECURITY.md and friends,
  // including extensionless README/SECURITY files).
  const DOC_PATHS = /(\.(md|markdown|rst|adoc)|(^|\/)(readme|security|support|privacy|manual|notice)[^/]*\.txt|(^|\/)(readme|security))$/i;
  // Source + build + config files (code/config evidence, excludes prose docs).
  const CODE_PATHS = /\.(c|h|cc|hh|cpp|hpp|cxx|ino|rs|go|py|rb|php|java|kt|kts|swift|m|mm|js|jsx|mjs|cjs|ts|tsx|cs|sh|bash|ps1|pl|lua|dart|scala|groovy|gradle|cmake|mk|conf|cfg|ini|yml|yaml|json|json5|toml|xml|tf|tfvars|hcl|proto|sql|properties|service|defconfig)$|(^|\/)(makefile|dockerfile[^/]*|cmakelists\.txt|sdkconfig[^/]*|platformio\.ini|kconfig)$/i;

  // ---- guarded helpers (must never throw, even on an empty/odd ctx) ------
  function findingsOf(ctx) { return ctx && Array.isArray(ctx.findings) ? ctx.findings : []; }
  function depMatch(ctx, re) {
    const ds = ctx && Array.isArray(ctx.deps) ? ctx.deps : [];
    for (const d of ds) { if (d && typeof d.name === 'string' && re.test(d.name)) return d.name; }
    return null;
  }
  function hit(ctx, re, pathsRe) {
    try {
      const r = ctx.helpers.grep(re, { paths: pathsRe, max: 3 });
      return r && r.length ? r[0] : null;
    } catch (e) { return null; }
  }
  function hitsOf(ctx, re, pathsRe, n) {
    try { return ctx.helpers.grep(re, { paths: pathsRe, max: n || 5 }) || []; } catch (e) { return []; }
  }
  // First hit whose LINE does not match the rejectLineRe (negation/context filter).
  function filteredHit(ctx, re, pathsRe, rejectLineRe) {
    for (const h of hitsOf(ctx, re, pathsRe, 8)) {
      if (h && !(typeof h.text === 'string' && rejectLineRe.test(h.text))) return h;
    }
    return null;
  }
  function docHit(ctx, re) { return hit(ctx, re, DOC_PATHS); }
  function codeHit(ctx, re) { return hit(ctx, re, CODE_PATHS); }
  function findPaths(ctx, re) {
    try { return ctx.helpers.find(re) || []; } catch (e) { return []; }
  }
  function readFile(ctx, p) {
    try { return ctx.helpers.read(p) || ''; } catch (e) { return ''; }
  }
  function anyContent(ctx, re, pathsRe) {
    try { return !!ctx.helpers.anyContent(re, pathsRe); } catch (e) { return false; }
  }
  function at(h) { return h && h.path ? (h.path + (h.line ? ':' + h.line : '')) : ''; }
  function ids(list, n) {
    const out = [];
    for (const f of list.slice(0, n || 3)) out.push((f && f.ruleId) ? f.ruleId : '?');
    return out.join(', ');
  }
  // Does any finding's title/ruleId match this regex?
  function findingTitle(ctx, re) {
    return findingsOf(ctx).filter(function (f) {
      return f && re.test(String(f.title || '') + ' ' + String(f.ruleId || ''));
    });
  }

  BT.rules.complianceNis2 = [

    // =====================================================================
    // Art. 21(2) - cybersecurity risk-management measures
    // =====================================================================
    {
      kind: 'criterion', id: 'NIS2-C01', category: 'nis2', weight: 4,
      label: 'Risk analysis and information system security policies documented (Art. 21(2)(a))',
      reference: ART('21(2)(a)') + ': policies on risk analysis and information system security',
      evaluate(ctx) {
        const policyFile = findPaths(ctx, /(^|\/)(security[-_]?policy|information[-_]?security[-_]?policy|isms|risk[-_]?(assessment|analysis|management)|threat[-_]?model)[^/]*\.(md|rst|txt|adoc)$/i);
        if (policyFile.length) {
          return { status: 'pass', evidence: 'Risk-analysis / security-policy document present: ' + policyFile[0] + '.' };
        }
        const strong = docHit(ctx, /\b(information[- ]security policy|security policy|risk (analysis|assessment|management)|threat[- ]model(l?ing)?|ISMS|ISO[ /-]?27001|risk register)\b/i);
        if (strong) return { status: 'pass', evidence: 'Risk-analysis / security-policy content found at ' + at(strong) + '.' };
        const weak = docHit(ctx, /\b(security (considerations|model|architecture|practices)|secure development)\b/i);
        if (weak) {
          return {
            status: 'partial',
            evidence: 'A security-considerations section exists (' + at(weak) + ') but no formal risk-analysis policy or risk assessment.',
            recommendation: 'Document an information security policy and a repeatable risk-analysis process (asset-based or scenario-based), and maintain a risk register. Art. 21(2)(a) requires policies on risk analysis and information system security.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No information security policy, risk analysis, or risk-management documentation found.',
          recommendation: 'Adopt and document an information security policy and a risk-analysis methodology covering the systems in scope. This is the foundational Art. 21(2)(a) measure assessors look for first.',
        };
      },
    },
    {
      kind: 'criterion', id: 'NIS2-C02', category: 'nis2', weight: 4,
      label: 'Incident handling process documented (Art. 21(2)(b))',
      reference: ART('21(2)(b)') + ': incident handling',
      evaluate(ctx) {
        const irFile = findPaths(ctx, /(^|\/)(incident[-_]?response|incident[-_]?handling|ir[-_]?plan|runbook[s]?|playbook[s]?)[^/]*\.(md|rst|txt|adoc)$/i);
        if (irFile.length) {
          return { status: 'pass', evidence: 'Incident-response plan / runbook present: ' + irFile[0] + '.' };
        }
        const secFiles = findPaths(ctx, /(^|\/)security\.(md|rst|txt)$/i);
        const secContent = secFiles.length ? readFile(ctx, secFiles[0]) : '';
        if (secContent && /(incident (response|handling|management)|incident[- ]response plan|escalation (process|path|procedure)|on[- ]?call|playbook|runbook)/i.test(secContent)) {
          return { status: 'pass', evidence: secFiles[0] + ' documents an incident handling / response process.' };
        }
        const strong = docHit(ctx, /\b(incident (response|handling|management) (plan|process|procedure|policy)|incident[- ]response plan|security incident process|escalation procedure)\b/i);
        if (strong) return { status: 'pass', evidence: 'Incident handling process documented at ' + at(strong) + '.' };
        const weak = docHit(ctx, /\b(incident|escalation|on[- ]?call)\b/i);
        if (weak) {
          return {
            status: 'partial',
            evidence: 'Incidents/escalation are mentioned (' + at(weak) + ') but no structured incident handling process is documented.',
            recommendation: 'Document an incident handling process: detection, triage and classification, containment, eradication, recovery, roles, and post-incident review. Add an incident section to SECURITY.md or a dedicated runbook (Art. 21(2)(b)).',
          };
        }
        return {
          status: 'fail',
          evidence: 'No incident response plan, runbook, or incident handling process found.',
          recommendation: 'Create an incident handling process and runbook covering detection through recovery and lessons learned, and reference it from SECURITY.md. Art. 21(2)(b) requires documented incident handling.',
        };
      },
    },
    {
      kind: 'criterion', id: 'NIS2-C03', category: 'nis2', weight: 3,
      label: 'Business continuity: backups, disaster recovery and crisis management (Art. 21(2)(c))',
      reference: ART('21(2)(c)') + ': business continuity, backup management, disaster recovery and crisis management',
      evaluate(ctx) {
        const docFile = findPaths(ctx, /(^|\/)(business[-_]?continuity|bcp|disaster[-_]?recovery|\bdr[-_]?plan|backup[-_]?policy|crisis[-_]?management)[^/]*\.(md|rst|txt|adoc)$/i);
        if (docFile.length) {
          return { status: 'pass', evidence: 'Business-continuity / disaster-recovery document present: ' + docFile[0] + '.' };
        }
        // Backup jobs / config evidence in code or CI (cron backups, snapshots, RTO/RPO).
        const code = codeHit(ctx, /\b(pg_dump|mysqldump|mongodump|restic|borgbackup|\bborg\b|duplicity|velero|barman|wal-g|wal-e|rsnapshot|aws backup|s3[-_ ]?(backup|snapshot)|volume[-_ ]?snapshot|ebs[-_ ]?snapshot|backup[-_ ]?(job|schedule|cron|policy)|\bRTO\b|\bRPO\b)/i);
        const doc = docHit(ctx, /\b(business continuity|disaster recovery|backup (and )?(restore|policy|strategy|schedule)|crisis management|failover|\bRTO\b|\bRPO\b|recovery (point|time) objective|restore (procedure|test))\b/i);
        if (code && doc) {
          return { status: 'pass', evidence: 'Backup/DR implementation evidence (' + at(code) + ') and business-continuity documentation (' + at(doc) + ') both present.' };
        }
        if (code || doc) {
          const have = code ? 'backup/DR implementation (' + at(code) + ')' : 'business-continuity documentation (' + at(doc) + ')';
          const missing = code ? 'documented continuity/recovery objectives (RTO/RPO, crisis management)' : 'implementation evidence (backup jobs, snapshots, tested restores)';
          return {
            status: 'partial',
            evidence: 'Found ' + have + ', but ' + missing + ' is absent.',
            recommendation: 'Complete the business-continuity picture: schedule and test backups, define RTO/RPO, document a disaster-recovery and crisis-management plan, and verify restores periodically (Art. 21(2)(c)).',
          };
        }
        return {
          status: 'fail',
          evidence: 'No business-continuity plan, disaster-recovery documentation, or backup configuration found.',
          recommendation: 'Establish backup management (scheduled, tested, off-site), a disaster-recovery plan with RTO/RPO, and crisis-management procedures, then document them. Art. 21(2)(c) requires business continuity measures.',
        };
      },
    },
    {
      kind: 'criterion', id: 'NIS2-C04', category: 'nis2', weight: 3,
      label: 'Supply chain security (Art. 21(2)(d))',
      reference: ART('21(2)(d)') + ': supply chain security, including security of suppliers and service providers',
      evaluate(ctx) {
        // Cross-check SBOM, dependency automation, pinned dependencies and signed
        // artifacts (the substance owned by the vulnmgmt pack) via helpers/findings.
        const sbom = findPaths(ctx, /(sbom|cyclonedx|\.cdx)\.(json|xml)$|\.spdx(\.json|\.yml|\.yaml)?$|(^|\/)bom\.(xml|json)$/i);
        const depAuto = findPaths(ctx, /(^|\/)\.github\/dependabot\.ya?ml$|(^|\/)renovate\.json5?$|(^|\/)\.renovaterc/i);
        const lockFiles = findPaths(ctx, /(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Pipfile\.lock|Cargo\.lock|go\.sum|composer\.lock|Gemfile\.lock|requirements\.txt)$/i);
        const signing = anyContent(ctx, /cosign|sigstore|gpg --detach-sign|minisign|slsa-framework|provenance/i) ||
          findPaths(ctx, /\.(sig|asc|minisig|intoto\.jsonl)$/i).length > 0;
        const supplyDoc = docHit(ctx, /\b(supply[- ]chain (security|risk)|third[- ]party (risk|security|assessment)|supplier (security|assessment|risk)|vendor (security|risk|assessment)|software bill of materials|SBOM)\b/i);
        const signals = [];
        if (sbom.length) signals.push('SBOM artifact (' + sbom[0] + ')');
        if (depAuto.length) signals.push('dependency automation (' + depAuto[0] + ')');
        if (lockFiles.length) signals.push('pinned dependencies via lockfile (' + lockFiles[0] + ')');
        if (signing) signals.push('artifact signing / provenance');
        if (supplyDoc) signals.push('supply-chain documentation (' + at(supplyDoc) + ')');
        if (signals.length >= 2) {
          return { status: 'pass', evidence: 'Supply-chain controls evidenced: ' + signals.join('; ') + '.' };
        }
        if (signals.length === 1) {
          return {
            status: 'partial',
            evidence: 'Partial supply-chain control: ' + signals[0] + ', but other measures are missing.',
            recommendation: 'Strengthen supply-chain security: publish an SBOM, enable Dependabot/Renovate, pin and lock dependencies, verify artifact signatures/provenance, and document supplier/third-party risk assessment (Art. 21(2)(d)).',
          };
        }
        return {
          status: 'fail',
          evidence: 'No SBOM, dependency automation, dependency lockfile, artifact signing, or supplier-risk documentation found.',
          recommendation: 'Address supply-chain security per Art. 21(2)(d): maintain an SBOM, lock and monitor dependencies (Dependabot/Renovate), verify signatures/provenance of third-party artifacts, and document how suppliers and service providers are assessed.',
        };
      },
    },
    {
      kind: 'criterion', id: 'NIS2-C05', category: 'nis2', weight: 3,
      label: 'Security in acquisition, development and maintenance, including vulnerability handling and disclosure (Art. 21(2)(e))',
      reference: ART('21(2)(e)') + ': security in network and information systems acquisition, development and maintenance, including vulnerability handling and disclosure',
      evaluate(ctx) {
        const security = findPaths(ctx, /(^|\/)security\.(md|rst|txt)$|(^|\/)\.well-known\/security\.txt$|(^|\/)security\.txt$/i);
        const ciSec = anyContent(ctx, /codeql|semgrep|bandit|gosec|brakeman|cppcheck|clang-tidy|sonar|snyk|trivy|grype|checkov|tfsec|zap/i, /\.github\/workflows\/.*\.ya?ml$/i);
        const sdlcDoc = docHit(ctx, /\b(secure (development|coding|sdlc|software development life ?cycle)|coordinated (vulnerability )?disclosure|responsible disclosure|threat[- ]model(l?ing)?|security review)\b/i);
        const signals = [];
        if (security.length) signals.push('disclosure policy (' + security[0] + ')');
        if (ciSec) signals.push('security scanning in CI');
        if (sdlcDoc) signals.push('secure-development / disclosure documentation (' + at(sdlcDoc) + ')');
        if (signals.length >= 2) {
          return { status: 'pass', evidence: 'Secure development and vulnerability handling evidenced: ' + signals.join('; ') + '.' };
        }
        if (signals.length === 1) {
          return {
            status: 'partial',
            evidence: 'Partial coverage: ' + signals[0] + ', but other secure-development and vulnerability-handling measures are missing.',
            recommendation: 'Combine a coordinated vulnerability disclosure policy (SECURITY.md / security.txt), automated security testing in CI (CodeQL, Semgrep, Trivy), and documented secure-development practices to satisfy Art. 21(2)(e).',
          };
        }
        return {
          status: 'fail',
          evidence: 'No disclosure policy, CI security scanning, or secure-development documentation found.',
          recommendation: 'Introduce security across the development lifecycle per Art. 21(2)(e): publish a coordinated vulnerability disclosure policy, run security scanning in CI, and document secure-development and maintenance practices.',
        };
      },
    },
    {
      kind: 'criterion', id: 'NIS2-C06', category: 'nis2', weight: 2,
      label: 'Policies to assess the effectiveness of risk-management measures (Art. 21(2)(f))',
      reference: ART('21(2)(f)') + ': policies and procedures to assess the effectiveness of cybersecurity risk-management measures',
      evaluate(ctx) {
        const docFile = findPaths(ctx, /(^|\/)(audit|pentest|penetration[-_]?test|assessment|security[-_]?review|effectiveness)[^/]*\.(md|rst|txt|adoc)$/i);
        if (docFile.length) {
          return { status: 'pass', evidence: 'Effectiveness-assessment document present: ' + docFile[0] + '.' };
        }
        const strong = docHit(ctx, /\b(penetration test(ing)?|\bpentest\b|security audit|internal audit|effectiveness (review|assessment|of (the )?controls)|control (testing|assessment)|red[- ]team|vulnerability assessment|periodic (review|assessment) of (security|controls))\b/i);
        if (strong) return { status: 'pass', evidence: 'Effectiveness-assessment activity documented at ' + at(strong) + '.' };
        const weak = docHit(ctx, /\b(audit|review (process|cadence)|metrics|kpi)\b/i);
        if (weak) {
          return {
            status: 'partial',
            evidence: 'Some review/audit activity is mentioned (' + at(weak) + ') but no defined process to assess control effectiveness (audits, penetration tests).',
            recommendation: 'Define how and how often you assess control effectiveness: schedule internal audits, penetration tests, and control reviews, and record the results (Art. 21(2)(f)).',
          };
        }
        return {
          status: 'fail',
          evidence: 'No audit, penetration-testing, or control-effectiveness assessment documentation found.',
          recommendation: 'Establish policies and procedures to evaluate the effectiveness of your cybersecurity measures, for example periodic internal audits and penetration tests with documented findings and follow-up (Art. 21(2)(f)).',
        };
      },
    },
    {
      kind: 'criterion', id: 'NIS2-C07', category: 'nis2', weight: 2,
      label: 'Basic cyber hygiene practices and security training (Art. 21(2)(g))',
      reference: ART('21(2)(g)') + ': basic cyber hygiene practices and cybersecurity training',
      evaluate(ctx) {
        const docFile = findPaths(ctx, /(^|\/)(security[-_]?training|awareness|cyber[-_]?hygiene|secure[-_]?coding)[^/]*\.(md|rst|txt|adoc)$/i);
        if (docFile.length) {
          return { status: 'pass', evidence: 'Cyber-hygiene / security-training document present: ' + docFile[0] + '.' };
        }
        const strong = docHit(ctx, /\b(security (awareness|training)|cyber (hygiene|awareness)|secure coding (guidelines|training|practices)|phishing (training|awareness|simulation)|onboarding security|password (policy|hygiene)|developer security training)\b/i);
        if (strong) return { status: 'pass', evidence: 'Cyber-hygiene / training content documented at ' + at(strong) + '.' };
        const weak = docHit(ctx, /\b(training|awareness|best practices|guidelines)\b/i);
        if (weak) {
          return {
            status: 'partial',
            evidence: 'General training/best-practice text exists (' + at(weak) + ') but no defined cyber-hygiene or security-training program.',
            recommendation: 'Document basic cyber-hygiene practices (patching, strong authentication, least privilege, secure coding) and a recurring security-awareness training program for staff and contributors (Art. 21(2)(g)).',
          };
        }
        return {
          status: 'fail',
          evidence: 'No security-training or cyber-hygiene documentation found.',
          recommendation: 'Provide and document basic cyber-hygiene guidance and regular security-awareness training; Art. 21(2)(g) makes this a baseline obligation for in-scope entities.',
        };
      },
    },
    {
      kind: 'criterion', id: 'NIS2-C08', category: 'nis2', weight: 3,
      label: 'Policies on the use of cryptography and encryption (Art. 21(2)(h))',
      reference: ART('21(2)(h)') + ': policies and procedures regarding the use of cryptography and, where appropriate, encryption',
      evaluate(ctx) {
        // Cross-reference crypto findings: a weak-crypto finding undermines the policy.
        const weakCrypto = findingTitle(ctx, /\b(md5|sha-?1|\bdes\b|\brc4\b|ecb mode|weak (cipher|hash|crypto)|insecure (random|cipher)|hardcoded (key|iv)|static (key|iv))\b/i)
          .filter(function (f) { return f.severity === 'critical' || f.severity === 'high'; });
        const cryptoCode = codeHit(ctx, /\b(TLSv1[._]?[23]|AES[-_]?(128|192|256)|AESGCM|aes_gcm|ChaCha20|libsodium|nacl|tweetnacl|crypto\.subtle|SSLContext|create_default_context|mbedtls|wolfSSL|openssl|bcrypt|scrypt|argon2|pbkdf2|Fernet|sqlcipher|AndroidKeyStore|SecKeychain)\b/i);
        const cryptoDoc = docHit(ctx, /\b(cryptograph(y|ic) (policy|standard|guideline|usage)|encryption (policy|standard|at rest|in transit)|key management|TLS 1\.[23]|approved (algorithms|ciphers)|use of cryptography)\b/i);
        if (weakCrypto.length) {
          return {
            status: 'fail',
            evidence: weakCrypto.length + ' weak-cryptography finding(s) (' + ids(weakCrypto) + '). The cryptography in use does not meet a defensible policy.',
            recommendation: 'Remove weak or deprecated algorithms (MD5, SHA-1, DES, RC4, ECB), adopt state-of-the-art primitives (AES-256-GCM, SHA-256+, TLS 1.2/1.3), and document an approved-algorithm cryptography policy with key management (Art. 21(2)(h)).',
          };
        }
        if (cryptoCode && cryptoDoc) {
          return { status: 'pass', evidence: 'Cryptography in use (' + at(cryptoCode) + ') and a documented cryptography/encryption policy (' + at(cryptoDoc) + ') both present.' };
        }
        if (cryptoCode || cryptoDoc) {
          const have = cryptoCode ? 'cryptography implementation (' + at(cryptoCode) + ')' : 'a cryptography/encryption policy (' + at(cryptoDoc) + ')';
          const missing = cryptoCode ? 'a documented cryptography policy (approved algorithms, key management)' : 'implementation evidence of the documented cryptography';
          return {
            status: 'partial',
            evidence: 'Found ' + have + ', but ' + missing + ' is absent.',
            recommendation: 'Pair implementation with policy: document approved algorithms and key management, and ensure code uses state-of-the-art encryption in transit (TLS 1.2/1.3) and at rest (Art. 21(2)(h)).',
          };
        }
        return {
          status: 'fail',
          evidence: 'No cryptography usage in code/config and no cryptography or encryption policy documented.',
          recommendation: 'Adopt and document a cryptography policy: approved algorithms and key lengths, key management, encryption in transit (TLS 1.2/1.3) and at rest where appropriate (Art. 21(2)(h)).',
        };
      },
    },
    {
      kind: 'criterion', id: 'NIS2-C09', category: 'nis2', weight: 3,
      label: 'Human resources security, access control and asset management (Art. 21(2)(i))',
      reference: ART('21(2)(i)') + ': human resources security, access control policies and asset management',
      evaluate(ctx) {
        const code = codeHit(ctx, /(\bRBAC\b|role[-_ ]?based|@PreAuthorize|@Secured\b|\[Authorize\]|\blogin_required\b|authenticate_user!|hasRole|hasAuthority|least[- ]privilege|permission[s]?[-_ ]?(check|guard|policy)|enforce[-_ ]?(permission|policy)|casbin|oso|opa[-_ ]?policy|policy\.rego)/i);
        const assetDoc = docHit(ctx, /\b(asset (inventory|management|register)|inventory of (assets|systems|devices)|access control (policy|matrix)|RBAC|role[- ]based access|least privilege|joiner[- ]mover[- ]leaver|onboarding[/ ]offboarding|HR security|personnel security)\b/i);
        const codowners = findPaths(ctx, /(^|\/)codeowners$/i);
        const signals = [];
        if (code) signals.push('access-control implementation (' + at(code) + ')');
        if (assetDoc) signals.push('access-control / asset-management documentation (' + at(assetDoc) + ')');
        if (codowners.length) signals.push('CODEOWNERS ownership mapping (' + codowners[0] + ')');
        if (signals.length >= 2) {
          return { status: 'pass', evidence: 'Access control and asset/ownership management evidenced: ' + signals.join('; ') + '.' };
        }
        if (signals.length === 1) {
          return {
            status: 'partial',
            evidence: 'Partial coverage: ' + signals[0] + ', but other HR-security / access-control / asset-management measures are missing.',
            recommendation: 'Round out Art. 21(2)(i): enforce role-based, least-privilege access control, maintain an asset inventory, and document HR-security practices (onboarding/offboarding, ownership via CODEOWNERS).',
          };
        }
        return {
          status: 'fail',
          evidence: 'No role-based/least-privilege access-control evidence, asset inventory, or HR-security documentation found.',
          recommendation: 'Implement and document access control (RBAC and least privilege), an asset inventory, and human-resources security procedures (joiner/mover/leaver, ownership of components) per Art. 21(2)(i).',
        };
      },
    },
    {
      kind: 'criterion', id: 'NIS2-C10', category: 'nis2', weight: 3,
      label: 'Multi-factor authentication and secured communications (Art. 21(2)(j))',
      reference: ART('21(2)(j)') + ': use of multi-factor authentication, secured voice/video/text and secured emergency communications',
      evaluate(ctx) {
        const dep = depMatch(ctx, /speakeasy|otplib|pyotp|rotp|node-2fa|simplewebauthn|@simplewebauthn|webauthn|fido2|django-otp|django-two-factor-auth|devise-two-factor|twilio|authenticator/i);
        const code = codeHit(ctx, /\b(multi[- ]?factor|\bMFA\b|two[- ]?factor|\b2FA\b|\bTOTP\b|\bHOTP\b|WebAuthn|FIDO2?|passkey|authenticator app|verify[-_ ]?(otp|totp|code)|otp[-_ ]?(verify|validate|secret)|navigator\.credentials)\b/i);
        if (dep || code) {
          return { status: 'pass', evidence: 'MFA / strong-authentication evidence: ' + (dep ? 'dependency "' + dep + '"' : 'code at ' + at(code)) + '.' };
        }
        const doc = docHit(ctx, /\b(multi[- ]?factor authentication|\bMFA\b|two[- ]?factor|\b2FA\b|\bTOTP\b|WebAuthn|FIDO|passkey|hardware (token|key)|secured (communications?|messaging)|end[- ]to[- ]end encrypt)\b/i);
        if (doc) {
          return {
            status: 'partial',
            evidence: 'MFA / secured communications mentioned in documentation (' + at(doc) + ') but no implementation or auth library detected.',
            recommendation: 'Back the documented MFA with implementation: integrate TOTP/WebAuthn (e.g. otplib, SimpleWebAuthn, pyotp) for administrative and remote access, and use secured (encrypted) channels for emergency communications (Art. 21(2)(j)).',
          };
        }
        return {
          status: 'fail',
          evidence: 'No multi-factor authentication, TOTP/WebAuthn, or secured-communications evidence found in code, dependencies, or documentation.',
          recommendation: 'Adopt multi-factor authentication (TOTP or WebAuthn/passkeys) for privileged and remote access, and use secured voice/video/text and emergency communications where appropriate, per Art. 21(2)(j).',
        };
      },
    },
    {
      kind: 'criterion', id: 'NIS2-C11', category: 'nis2', weight: 2,
      label: 'Detection: security logging and monitoring for events (Art. 21(2)(b))',
      reference: ART('21(2)(b)') + ': incident handling, including detection through security logging and monitoring',
      evaluate(ctx) {
        const event = codeHit(ctx, /(audit[-_ ]?(log|trail)|security[-_ ]?(event|log)|\bSIEM\b|fail2ban|auditd|elastic[-_ ]?(siem|security)|wazuh|osquery|falco|\blog(ger|ging)?[.\w]{0,20}\s*\(.{0,80}(fail(ed|ure)?\s+(login|auth)|(login|sign[- ]?in|authenticat\w*|authori[sz]ation)\s+(fail|attempt|denied|error|reject)|invalid (credential|password)|unauthori[sz]ed|access denied))/i);
        if (event) return { status: 'pass', evidence: 'Security logging / monitoring evidence at ' + at(event) + '.' };
        const logDep = depMatch(ctx, /winston|pino|bunyan|log4j|log4net|logback|slf4j|structlog|loguru|serilog|nlog|logrus|monolog|opentelemetry|prometheus|datadog|sentry/i);
        const doc = docHit(ctx, /\b(security (logging|monitoring)|audit (log|trail)|\bSIEM\b|log (collection|aggregation|retention)|monitoring (and|&) alerting|detection (rules?|use cases?))\b/i);
        if (logDep || doc) {
          return {
            status: 'partial',
            evidence: doc ? 'Security logging/monitoring documented (' + at(doc) + ') but no security-event logging detected in code.' : 'Logging/observability framework present ("' + logDep + '") but no security-relevant events (auth failures, access denials) appear to be logged or forwarded to a SIEM.',
            recommendation: 'Log security-relevant events (failed logins, privilege changes, access denials, configuration changes) with timestamps and forward them to centralized monitoring/SIEM with alerting, so incidents can be detected promptly (Art. 21(2)(b)).',
          };
        }
        return {
          status: 'fail',
          evidence: 'No security logging, monitoring, or SIEM/detection evidence found.',
          recommendation: 'Implement security logging and monitoring: capture authentication and authorization events, centralize logs, and add alerting (SIEM or equivalent) so incidents are detected and can be handled per Art. 21(2)(b).',
        };
      },
    },

    // =====================================================================
    // Art. 23 - incident reporting obligations
    // =====================================================================
    {
      kind: 'criterion', id: 'NIS2-C12', category: 'nis2', weight: 3,
      label: 'Incident reporting timelines documented (24h / 72h / 1 month) (Art. 23)',
      reference: ART('23') + ': early warning within 24 hours, incident notification within 72 hours, final report within one month',
      evaluate(ctx) {
        // Strong: explicit CSIRT/competent-authority notification with timing.
        const strongHit = docHit(ctx, /\b(CSIRT|competent authority)\b[^.\n]{0,90}\b(24|72|hour|month|notif\w*|report\w*|early warning)|(24[- ]?hour|72[- ]?hour|one[- ]month|1[- ]month)[^.\n]{0,60}\b(CSIRT|competent authority|notif\w*|report\w*|early warning)|early warning[^.\n]{0,60}\b(24|hour|CSIRT|incident)/i);
        if (strongHit) {
          return { status: 'pass', evidence: 'Art. 23 reporting timeline (CSIRT/competent authority, 24h/72h/1 month) referenced at ' + at(strongHit) + '.' };
        }
        const irFile = findPaths(ctx, /(^|\/)(incident[-_]?response|incident[-_]?handling|incident[-_]?reporting|ir[-_]?plan)[^/]*\.(md|rst|txt|adoc)$/i);
        const secFiles = findPaths(ctx, /(^|\/)security\.(md|rst|txt)$/i);
        const irContent = (irFile.length ? readFile(ctx, irFile[0]) : '') || (secFiles.length ? readFile(ctx, secFiles[0]) : '');
        if (irContent && /(incident (reporting|notification)|report (an? )?incident|notify (the )?(authority|regulator|csirt)|reporting (obligation|requirement|process|timeline))/i.test(irContent)) {
          return {
            status: 'partial',
            evidence: (irFile[0] || secFiles[0]) + ' describes incident reporting but does not state the Art. 23 CSIRT timelines (24h early warning, 72h notification, 1-month final report).',
            recommendation: 'Add the Art. 23 timelines to the incident-reporting procedure: a 24-hour early warning, a 72-hour incident notification, and a final report within one month, addressed to the national CSIRT or competent authority.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No incident-reporting timelines or CSIRT/competent-authority notification process documented.',
          recommendation: 'Document the Art. 23 reporting workflow: who decides, who notifies, and the 24-hour early warning, 72-hour notification, and one-month final report deadlines to the national CSIRT or competent authority.',
        };
      },
    },

    // =====================================================================
    // Art. 20 - governance
    // =====================================================================
    {
      kind: 'criterion', id: 'NIS2-C13', category: 'nis2', weight: 1,
      label: 'Management bodies approve and oversee the risk-management measures (Art. 20)',
      reference: ART('20') + ': governance, where management bodies approve and oversee cybersecurity risk-management measures and follow training',
      evaluate(ctx) {
        const docFile = findPaths(ctx, /(^|\/)(governance|security[-_]?governance|oversight|accountab\w*|management[-_]?responsib\w*)[^/]*\.(md|rst|txt|adoc)$/i);
        if (docFile.length) {
          return { status: 'pass', evidence: 'Governance / oversight document present: ' + docFile[0] + '.' };
        }
        const strong = docHit(ctx, /\b(management (body|board|approval|oversight|responsib\w*)|board (approval|oversight)|approved by (the )?(management|board|leadership|cto|ciso)|executive (sponsor|oversight|sign[- ]?off)|security governance|accountab\w* for (security|cybersecurity)|risk (owner|acceptance)|\bCISO\b|security committee)\b/i);
        if (strong) return { status: 'pass', evidence: 'Management approval / governance accountability documented at ' + at(strong) + '.' };
        const weak = docHit(ctx, /\b(governance|roles? (and|&) responsibilit|ownership|steering)\b/i);
        if (weak) {
          return {
            status: 'partial',
            evidence: 'Some governance/ownership language exists (' + at(weak) + ') but management-body approval and oversight of the cybersecurity measures is not documented.',
            recommendation: 'Record that the management body approves the cybersecurity risk-management measures, oversees their implementation, and receives training, naming accountable roles (e.g. CISO, board sponsor). Art. 20 places this duty on management.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No governance, management approval, or oversight documentation for the cybersecurity measures found.',
          recommendation: 'Document governance per Art. 20: the management body must approve the cybersecurity risk-management measures, oversee their implementation, and undergo cybersecurity training. Name the accountable roles.',
        };
      },
    },

    // =====================================================================
    // Informational note (no score impact)
    // =====================================================================
    {
      kind: 'finding', id: 'NIS2-001', category: 'nis2', severity: 'info',
      title: 'NIS2 applies to essential and important entities; national transposition was due 17 October 2024',
      cwe: 'CWE-1059',
      compliance: ['NIS2 Directive (EU) 2022/2555 Art. 2', 'NIS2 Directive (EU) 2022/2555 Art. 3', 'NIS2 Directive (EU) 2022/2555 Art. 41'],
      repoCheck() {
        return [{
          message: 'NIS2 Directive (EU) 2022/2555 applies to "essential" and "important" entities in the sectors listed in Annexes I and II (Art. 2-3). National transposition into Member State law was due by 17 October 2024 (Art. 41), so the obligations are enforced through national implementing law rather than the directive directly. Confirm whether your organization is in scope and which national authority and CSIRT it must report to; this readiness checklist assesses the Art. 20, 21 and 23 measures only.',
        }];
      },
      remediation: 'Determine whether your organization qualifies as an essential or important entity under the national NIS2 transposition law, register with the competent authority where required, and align the Art. 21(2) measures and Art. 23 reporting workflow accordingly.',
    },
  ];
})(globalThis);
