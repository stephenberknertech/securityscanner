/* Berkner Tech Security Scanner - secrets & credential hygiene rule pack */
(function (g) {
  'use strict';
  const BT = (g.BTScan = g.BTScan || {});
  BT.rules = BT.rules || {};

  const CRA_SECRETS = 'CRA (EU) 2024/2847 Annex I Part I(2)(d): protection from unauthorized access';
  const KEYMGMT = 'FIPS 140-3 / NIST SP 800-57: key management';

  BT.rules.secrets = [
    // ---- Cloud provider credentials ----
    {
      kind: 'finding', id: 'SEC-001', category: 'secrets', severity: 'critical',
      title: 'AWS access key ID committed to repository', cwe: 'CWE-798',
      compliance: [CRA_SECRETS, KEYMGMT],
      pattern: /\b(AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/, redact: true,
      remediation: 'Revoke this key in AWS IAM immediately, rotate all credentials, purge it from git history (git filter-repo), and move to environment variables or a secrets manager.',
    },
    {
      kind: 'finding', id: 'SEC-002', category: 'secrets', severity: 'critical',
      title: 'AWS secret access key committed to repository', cwe: 'CWE-798',
      compliance: [CRA_SECRETS, KEYMGMT],
      pattern: /\baws_?secret_?(access_?)?key\b['"\s:=]+['"][A-Za-z0-9/+=]{40}['"]/i, redact: true,
      remediation: 'Revoke and rotate the secret key immediately and purge it from git history.',
    },
    {
      kind: 'finding', id: 'SEC-003', category: 'secrets', severity: 'critical',
      title: 'Google API key committed to repository', cwe: 'CWE-798',
      compliance: [CRA_SECRETS],
      pattern: /\bAIza[0-9A-Za-z_-]{35}\b/, redact: true,
      remediation: 'Restrict or delete the key in Google Cloud Console, then rotate. Apply API restrictions and HTTP referrer/IP restrictions to all keys.',
    },
    {
      kind: 'finding', id: 'SEC-004', category: 'secrets', severity: 'critical',
      title: 'GitHub token committed to repository', cwe: 'CWE-798',
      compliance: [CRA_SECRETS],
      pattern: /\b(ghp_[A-Za-z0-9]{36}|gho_[A-Za-z0-9]{36}|ghs_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,})\b/, redact: true,
      remediation: 'Revoke the token at github.com/settings/tokens and rotate any systems that used it.',
    },
    {
      kind: 'finding', id: 'SEC-005', category: 'secrets', severity: 'critical',
      title: 'Private key material committed to repository', cwe: 'CWE-321',
      compliance: [CRA_SECRETS, KEYMGMT],
      pattern: /-----BEGIN (RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY( BLOCK)?-----/,
      remediation: 'Treat the key as compromised: rotate the key pair, reissue certificates, and store private keys in an HSM/secrets manager, never in source control.',
    },
    {
      kind: 'finding', id: 'SEC-006', category: 'secrets', severity: 'critical',
      title: 'Stripe live secret key committed to repository', cwe: 'CWE-798',
      compliance: [CRA_SECRETS],
      pattern: /\bsk_live_[0-9a-zA-Z]{20,}\b/, redact: true,
      remediation: 'Roll the key in the Stripe dashboard immediately. Live payment credentials grant direct financial access.',
    },
    {
      kind: 'finding', id: 'SEC-007', category: 'secrets', severity: 'high',
      title: 'Slack token or webhook committed to repository', cwe: 'CWE-798',
      compliance: [CRA_SECRETS],
      pattern: /\b(xox[baprs]-[0-9A-Za-z-]{10,})\b|hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/, redact: true,
      remediation: 'Revoke the token/webhook in Slack admin settings and rotate.',
    },
    {
      kind: 'finding', id: 'SEC-008', category: 'secrets', severity: 'high',
      title: 'Generic API key / token assigned in source', cwe: 'CWE-798',
      compliance: [CRA_SECRETS],
      excludePattern: /(^|\/)(test|tests|spec|specs|__tests__|examples?|docs?|samples?)\//i,
      pattern: /\b(api[_-]?key|api[_-]?secret|auth[_-]?token|access[_-]?token|client[_-]?secret)\b\s*[:=]\s*['"][A-Za-z0-9_\-/.+]{16,}['"]/i, redact: true,
      remediation: 'Move secrets to environment variables or a secrets manager (Vault, AWS Secrets Manager, Doppler) and rotate the exposed value.',
    },
    {
      kind: 'finding', id: 'SEC-009', category: 'secrets', severity: 'high',
      title: 'Hardcoded password assigned in source', cwe: 'CWE-259',
      compliance: [CRA_SECRETS, 'RED 2014/53/EU Art. 3.3(d) via EN 18031-1 (no default/hardcoded credentials)'],
      excludePattern: /(^|\/)(test|tests|spec|specs|__tests__|examples?|docs?|samples?)\//i,
      pattern: /\b(password|passwd|pwd)\b\s*[:=]\s*['"](?!\s*['"]|\$\{|%s|\{\{|<|\*\*\*|changeme|xxx)[^'"]{6,}['"]/i, redact: true,
      remediation: 'Remove the literal password; load it from configuration injected at deploy time and rotate the credential.',
    },
    {
      kind: 'finding', id: 'SEC-010', category: 'secrets', severity: 'high',
      title: 'Credentials embedded in connection string / URL', cwe: 'CWE-522',
      compliance: [CRA_SECRETS],
      pattern: /\b(mysql|postgres(ql)?|mongodb(\+srv)?|redis|amqp|ftp|smtp):\/\/[^\s'"/@:]{1,64}:[^\s'"@]{4,}@[^\s'"]+/i, redact: true,
      remediation: 'Strip credentials from connection URIs; supply them via environment variables or managed identities, and rotate the exposed account.',
    },
    {
      kind: 'finding', id: 'SEC-011', category: 'secrets', severity: 'high',
      title: 'npm registry auth token in .npmrc', cwe: 'CWE-798',
      compliance: [CRA_SECRETS],
      filePattern: /\.npmrc$/i,
      pattern: /_auth(Token)?\s*=\s*[^\s$]{8,}/i, redact: true,
      remediation: 'Remove the token from .npmrc (use NPM_TOKEN env substitution: ${NPM_TOKEN}) and revoke it on the registry.',
    },
    {
      kind: 'finding', id: 'SEC-012', category: 'secrets', severity: 'high',
      title: 'Azure storage connection string committed', cwe: 'CWE-798',
      compliance: [CRA_SECRETS],
      pattern: /DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9/+=]{40,}/, redact: true,
      remediation: 'Regenerate the storage account key in Azure and switch to managed identities or SAS tokens with least privilege.',
    },
    {
      kind: 'finding', id: 'SEC-013', category: 'secrets', severity: 'medium',
      title: 'Hardcoded JWT committed to repository', cwe: 'CWE-798',
      compliance: [CRA_SECRETS],
      excludePattern: /(^|\/)(test|tests|spec|specs|__tests__|examples?|docs?|samples?)\//i,
      pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/, redact: true,
      remediation: 'Invalidate the token (rotate the signing key if needed) and never commit bearer tokens; they often outlive their intended scope.',
    },
    {
      kind: 'finding', id: 'SEC-014', category: 'secrets', severity: 'high',
      title: 'Basic-auth credentials in URL', cwe: 'CWE-522',
      compliance: [CRA_SECRETS],
      pattern: /https?:\/\/[A-Za-z0-9._%-]{1,64}:[^@\s'"]{4,}@[A-Za-z0-9.-]+/, redact: true,
      remediation: 'Remove embedded credentials from URLs; use an auth header sourced from secret storage and rotate the account.',
    },
    {
      kind: 'finding', id: 'SEC-015', category: 'secrets', severity: 'high',
      title: 'SendGrid / Twilio / messaging service key committed', cwe: 'CWE-798',
      compliance: [CRA_SECRETS],
      pattern: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}|SK[0-9a-fA-F]{32}|AC[0-9a-fA-F]{32}:[0-9a-zA-Z]{16,})\b/, redact: true,
      remediation: 'Revoke the key with the provider and rotate; messaging keys are abused for spam/phishing within hours of exposure.',
    },
    {
      kind: 'finding', id: 'SEC-016', category: 'secrets', severity: 'medium',
      title: 'Telegram bot token / Discord webhook committed', cwe: 'CWE-798',
      compliance: [CRA_SECRETS],
      pattern: /\b\d{8,10}:AA[A-Za-z0-9_-]{32,33}\b|discord(app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{20,}/, redact: true,
      remediation: 'Regenerate the bot token / delete the webhook and recreate it.',
    },
    // ---- Embedded-specific credential leaks ----
    {
      kind: 'finding', id: 'SEC-017', category: 'secrets', severity: 'high',
      title: 'Wi-Fi credentials hardcoded in firmware source', cwe: 'CWE-798',
      profiles: ['embedded', 'hardware'],
      compliance: [CRA_SECRETS, 'RED 2014/53/EU Art. 3.3(d) via EN 18031-1'],
      pattern: /WiFi(Multi)?\.(begin|addAP)\s*\(\s*"[^"]+"\s*,\s*"[^"]{4,}"|wifi_set_(ssid|password)\s*\(\s*"[^"]+"/, redact: true,
      remediation: 'Provision Wi-Fi credentials at runtime (captive portal, BLE provisioning, WPS alternative) and store them encrypted (e.g. ESP-IDF NVS encryption), never in source.',
    },
    // ---- Repo-level checks ----
    {
      kind: 'finding', id: 'SEC-018', category: 'secrets', severity: 'high',
      title: 'Environment file (.env) committed to repository', cwe: 'CWE-538',
      compliance: [CRA_SECRETS],
      repoCheck(ctx) {
        const hits = ctx.helpers.find(/(^|\/)\.env(\.local|\.production|\.prod|\.dev(elopment)?|\.staging)?$/i)
          .filter(p => !/\.env\.(example|sample|template|dist)$/i.test(p));
        return hits.map(p => ({ path: p, message: 'Environment file "' + p + '" is committed to the repository' }));
      },
      remediation: 'Add .env* to .gitignore, commit only a sanitized .env.example, rotate every value the file contained, and purge it from git history.',
    },
    {
      kind: 'finding', id: 'SEC-019', category: 'secrets', severity: 'critical',
      title: 'Key/certificate file committed to repository', cwe: 'CWE-321',
      compliance: [CRA_SECRETS, KEYMGMT],
      repoCheck(ctx) {
        const hits = ctx.helpers.find(/\.(pem|p12|pfx|jks|keystore|key)$/i)
          .filter(p => !/(public|pub|example|sample|test|spec|fixture|ca-bundle|cacert|truststore)/i.test(p));
        return hits.map(p => ({ path: p, message: 'Potential private key material: ' + p }));
      },
      remediation: 'Verify whether these files contain private material; if so rotate the keys, remove the files, and purge git history.',
    },
    {
      kind: 'finding', id: 'SEC-020', category: 'secrets', severity: 'medium',
      title: 'Shell history / credentials store committed', cwe: 'CWE-538',
      compliance: [CRA_SECRETS],
      repoCheck(ctx) {
        const hits = ctx.helpers.find(/(^|\/)(\.bash_history|\.zsh_history|\.netrc|\.pgpass|\.git-credentials|id_rsa|id_ed25519|id_ecdsa)$/i);
        return hits.map(p => ({ path: p, message: 'Sensitive dotfile committed: ' + p }));
      },
      remediation: 'Remove these files, rotate any credentials they reference, and purge them from git history.',
    },
    // ---- Criteria (positive checklist for the rubric) ----
    {
      kind: 'criterion', id: 'SEC-C01', category: 'secrets', weight: 3,
      label: '.gitignore excludes environment/secret files',
      reference: 'OWASP ASVS 14.3 / CRA Annex I Part I(2)(d)',
      evaluate(ctx) {
        const gi = ctx.helpers.read('.gitignore');
        if (!gi) return { status: 'fail', evidence: 'No .gitignore found.', recommendation: 'Add a .gitignore that excludes .env*, *.pem, *.key, and local config containing secrets.' };
        const covers = /\.env/.test(gi);
        return covers
          ? { status: 'pass', evidence: '.gitignore covers .env files.' }
          : { status: 'partial', evidence: '.gitignore exists but does not exclude .env files.', recommendation: 'Add ".env*" (and key/cert patterns) to .gitignore.' };
      },
    },
    {
      kind: 'criterion', id: 'SEC-C02', category: 'secrets', weight: 3,
      label: 'Automated secret scanning configured (CI or pre-commit)',
      reference: 'NIST SSDF PW.5 / CRA Annex I Part II(2)',
      evaluate(ctx) {
        const cfg = ctx.helpers.find(/(^|\/)(\.gitleaks\.toml|gitleaks\.toml|\.trufflehog|\.pre-commit-config\.yaml|\.secrets\.baseline)$/i);
        const ci = ctx.helpers.anyContent(/gitleaks|trufflehog|detect-secrets|secret[- ]?scan/i, /\.github\/workflows\/.*\.ya?ml$/i);
        if (cfg.length || ci) return { status: 'pass', evidence: 'Secret scanning tooling detected (' + (cfg[0] || 'CI workflow') + ').' };
        return { status: 'fail', evidence: 'No gitleaks/trufflehog/detect-secrets configuration found.', recommendation: 'Add a secret-scanning step (e.g. gitleaks) to CI and as a pre-commit hook.' };
      },
    },
    {
      kind: 'criterion', id: 'SEC-C03', category: 'secrets', weight: 2,
      label: 'Example configuration provided instead of real configuration',
      reference: 'OWASP ASVS 14.1',
      evaluate(ctx) {
        const examples = ctx.helpers.find(/\.env\.(example|sample|template|dist)$|config\.(example|sample)\./i);
        const realEnv = ctx.helpers.find(/(^|\/)\.env$/);
        if (realEnv.length) return { status: 'fail', evidence: 'A real .env file is committed.', recommendation: 'Replace committed .env with .env.example documenting required variables.' };
        if (examples.length) return { status: 'pass', evidence: 'Example config present: ' + examples[0] };
        return { status: 'na', evidence: 'No environment-style configuration detected.' };
      },
    },
  ];
})(globalThis);
