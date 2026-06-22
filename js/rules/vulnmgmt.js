/* Berkner Tech Security Scanner - vulnerability handling & security documentation rule pack */
(function (g) {
  'use strict';
  const BT = (g.BTScan = g.BTScan || {});
  BT.rules = BT.rules || {};

  const CRA_P2 = n => 'CRA (EU) 2024/2847 Annex I Part II(' + n + '): vulnerability handling';

  BT.rules.vulnmgmt = [
    {
      kind: 'criterion', id: 'VM-01', category: 'vulnmgmt', weight: 5,
      label: 'Security policy with vulnerability disclosure process (SECURITY.md)',
      reference: CRA_P2('5') + ' / ISO 29147',
      evaluate(ctx) {
        const hits = ctx.helpers.find(/(^|\/)security\.(md|rst|txt)$/i);
        if (!hits.length) return { status: 'fail', evidence: 'No SECURITY.md found.', recommendation: 'Publish a SECURITY.md describing how to report vulnerabilities, the response SLA, and supported versions.' };
        const content = (ctx.helpers.read(hits[0]) || '').toLowerCase();
        const hasContact = /(report|disclos|contact|email|mailto|hackerone|bugcrowd|advisor)/.test(content);
        return hasContact
          ? { status: 'pass', evidence: hits[0] + ' present with reporting instructions.' }
          : { status: 'partial', evidence: hits[0] + ' exists but lacks clear reporting contact/process.', recommendation: 'Add a reporting channel (email/HackerOne) and a response-time commitment.' };
      },
    },
    {
      kind: 'criterion', id: 'VM-02', category: 'vulnmgmt', weight: 4,
      label: 'Software Bill of Materials (SBOM) published',
      reference: 'CRA Annex I Part II(1) / NTIA minimum elements',
      evaluate(ctx) {
        const sbom = ctx.helpers.find(/(sbom|cyclonedx|\.cdx)\.(json|xml)$|\.spdx(\.json|\.yml|\.yaml)?$|(^|\/)bom\.(xml|json)$/i);
        const ci = ctx.helpers.anyContent(/cyclonedx|spdx|syft|sbom/i, /\.github\/workflows\/.*\.ya?ml$/i);
        if (sbom.length) return { status: 'pass', evidence: 'SBOM artifact: ' + sbom[0] };
        if (ci) return { status: 'partial', evidence: 'SBOM generation referenced in CI but no artifact committed.', recommendation: 'Publish the generated SBOM with each release.' };
        return { status: 'fail', evidence: 'No SPDX/CycloneDX SBOM found.', recommendation: 'Generate an SBOM (e.g. syft, cyclonedx-cli) in CI and attach it to releases. This is mandatory under CRA for products with digital elements.' };
      },
    },
    {
      kind: 'criterion', id: 'VM-03', category: 'vulnmgmt', weight: 4,
      label: 'Automated dependency update / vulnerability monitoring',
      reference: CRA_P2('2') + ': identify and document vulnerabilities',
      evaluate(ctx) {
        const cfg = ctx.helpers.find(/(^|\/)\.github\/dependabot\.ya?ml$|(^|\/)renovate\.json5?$|(^|\/)\.renovaterc/i);
        if (cfg.length) return { status: 'pass', evidence: 'Dependency automation: ' + cfg[0] };
        return { status: 'fail', evidence: 'No Dependabot/Renovate configuration found.', recommendation: 'Enable Dependabot (free on GitHub) or Renovate to get automatic alerts and PRs for vulnerable dependencies.' };
      },
    },
    {
      kind: 'criterion', id: 'VM-04', category: 'vulnmgmt', weight: 3,
      label: 'Static analysis / security testing in CI',
      reference: CRA_P2('3') + ': effective and regular tests / NIST SSDF PW.8',
      evaluate(ctx) {
        const workflows = ctx.helpers.find(/\.github\/workflows\/.*\.ya?ml$/i);
        if (!workflows.length) return { status: 'fail', evidence: 'No CI workflows found.', recommendation: 'Add CI with at least one security scan (CodeQL, Semgrep, cppcheck, bandit...).' };
        const hasSec = ctx.helpers.anyContent(/codeql|semgrep|bandit|gosec|brakeman|cppcheck|clang-tidy|sonar|snyk|trivy|grype|checkov|tfsec|zap/i, /\.github\/workflows\/.*\.ya?ml$/i);
        return hasSec
          ? { status: 'pass', evidence: 'Security scanning step found in CI workflows.' }
          : { status: 'partial', evidence: 'CI exists but no security scanning step detected.', recommendation: 'Add CodeQL (free for public repos) or Semgrep to the pipeline.' };
      },
    },
    {
      kind: 'criterion', id: 'VM-05', category: 'vulnmgmt', weight: 2,
      label: 'License file present',
      reference: 'Supply-chain transparency baseline',
      evaluate(ctx) {
        const lic = ctx.helpers.find(/(^|\/)(license|licence|copying)(\.(md|txt|rst))?$/i);
        return lic.length
          ? { status: 'pass', evidence: lic[0] + ' present.' }
          : { status: 'fail', evidence: 'No LICENSE file.', recommendation: 'Add a license. Unlicensed code is a legal and supply-chain risk for downstream users.' };
      },
    },
    {
      kind: 'criterion', id: 'VM-06', category: 'vulnmgmt', weight: 2,
      label: 'Change log / release notes maintained',
      reference: 'CRA Annex II(6): information for users about updates',
      evaluate(ctx) {
        const cl = ctx.helpers.find(/(^|\/)(changelog|changes|news|releases)(\.(md|txt|rst))?$/i);
        return cl.length
          ? { status: 'pass', evidence: cl[0] + ' present.' }
          : { status: 'fail', evidence: 'No changelog found.', recommendation: 'Maintain a CHANGELOG.md so users can identify security-relevant updates.' };
      },
    },
    {
      kind: 'criterion', id: 'VM-07', category: 'vulnmgmt', weight: 2,
      label: 'Contributing / code review guidelines present',
      reference: 'NIST SSDF PO.3',
      evaluate(ctx) {
        const c = ctx.helpers.find(/(^|\/)contributing(\.(md|rst|txt))?$|(^|\/)codeowners$/i);
        return c.length
          ? { status: 'pass', evidence: c[0] + ' present.' }
          : { status: 'fail', evidence: 'No CONTRIBUTING.md or CODEOWNERS.', recommendation: 'Add CONTRIBUTING.md and CODEOWNERS to enforce review of security-sensitive paths.' };
      },
    },
    {
      kind: 'criterion', id: 'VM-08', category: 'vulnmgmt', weight: 2,
      label: 'README documents the project and its security posture',
      reference: 'CRA Annex II: information and instructions to the user',
      evaluate(ctx) {
        const readmes = ctx.helpers.find(/(^|\/)readme(\.(md|rst|txt))?$/i);
        if (!readmes.length) return { status: 'fail', evidence: 'No README found.', recommendation: 'Add a README covering intended use, configuration, and update process.' };
        const txt = (ctx.helpers.read(readmes[0]) || '').toLowerCase();
        const security = /(securit|vulnerab|update|patch|encrypt)/.test(txt);
        return security
          ? { status: 'pass', evidence: readmes[0] + ' present and mentions security/updates.' }
          : { status: 'partial', evidence: readmes[0] + ' present but says nothing about security or updates.', recommendation: 'Document the update mechanism and where to report security issues.' };
      },
    },
    {
      kind: 'criterion', id: 'VM-09', category: 'vulnmgmt', weight: 2,
      label: 'Release artifact signing / verification in use',
      reference: 'CRA Annex I Part I(2)(f): integrity protection / SLSA',
      evaluate(ctx) {
        const sig = ctx.helpers.anyContent(/cosign|sigstore|gpg --detach-sign|minisign|slsa-framework|provenance/i) ||
          ctx.helpers.find(/\.(sig|asc|minisig|intoto\.jsonl)$/i).length > 0;
        return sig
          ? { status: 'pass', evidence: 'Artifact signing tooling or signatures detected.' }
          : { status: 'fail', evidence: 'No release signing (cosign/GPG/SLSA provenance) detected.', recommendation: 'Sign release artifacts (cosign is free) so users can verify integrity. This is required for secure update channels.' };
      },
    },
    {
      kind: 'criterion', id: 'VM-10', category: 'vulnmgmt', weight: 2,
      label: 'security.txt or equivalent contact published',
      reference: 'RFC 9116 / CRA Annex I Part II(5)',
      evaluate(ctx) {
        const st = ctx.helpers.find(/(^|\/)\.well-known\/security\.txt$|(^|\/)security\.txt$/i);
        if (st.length) return { status: 'pass', evidence: st[0] + ' present.' };
        const sec = ctx.helpers.find(/(^|\/)security\.(md|rst|txt)$/i);
        if (sec.length) return { status: 'partial', evidence: 'SECURITY.md exists; no RFC 9116 security.txt for the deployed product.', recommendation: 'Serve /.well-known/security.txt on production hosts.' };
        return { status: 'fail', evidence: 'No security contact file found.', recommendation: 'Publish security.txt (RFC 9116) with a contact and disclosure policy URL.' };
      },
    },
  ];
})(globalThis);
