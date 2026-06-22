# Berkner Tech Security Scanner - Rule Pack Specification (v1)

This document is the **binding contract** for rule packs under `js/rules/`. The engine
(`js/core/engine.js`) and scoring model (`js/core/scoring.js`) consume rules exactly as
specified here. Rules run **in the browser and in Node** - no DOM, no network, no Node APIs.

## Pack file shape

Each pack is a plain script (no imports/exports) that registers itself on the global:

```js
/* Berkner Tech Security Scanner - <domain> rule pack */
(function (g) {
  'use strict';
  const BT = (g.BTScan = g.BTScan || {});
  BT.rules = BT.rules || {};
  BT.rules.myPackName = [ /* rule objects */ ];
})(globalThis);
```

The namespace (`myPackName`) must be unique per pack. The engine flattens all packs.

## Two kinds of rules

### 1. `finding` rules - pattern detections over file contents

```js
{
  kind: 'finding',
  id: 'CRY-001',                  // unique, pack-prefixed (see prefixes below)
  category: 'crypto',             // one of the category ids below
  title: 'MD5 used in a security context',
  severity: 'high',               // critical | high | medium | low | info
  cwe: 'CWE-328',                 // optional
  compliance: ['FIPS 140-3 (SP 800-131A: MD5 not approved)', 'CRA Annex I Part I(2)(e)'],
  profiles: ['embedded'],         // optional - rule only runs when one of these profiles is active
  filePattern: /\.(c|h|py|js)$/i, // optional regex on the file PATH; omit = all text files
  excludePattern: /test|spec|example|fixture|mock/i, // optional path regex to skip
  pattern: /\bmd5\s*\(/i,         // per-LINE regex (default). Add `multiline: true` to run on whole file.
  redact: false,                  // true means the matched text is masked in the report excerpt (use for secrets)
  maxReports: 10,                 // optional, default 10 occurrences reported per rule per repo
  remediation: 'Replace MD5 with SHA-256 or SHA-3 ...', // 1-3 sentences, actionable
}
```

Instead of `pattern`, a rule may use a function:

- `check(file, ctx) -> [{ line, excerpt?, message? }]` - runs once per candidate file.
  `file = { path, content, lines (array), ext, vendored }`.
- `repoCheck(ctx) -> [{ path?, line?, excerpt?, message? }]` - runs ONCE per repo
  (use for tree-presence findings, e.g. a committed `.env` file).

`check`/`repoCheck` must never throw - guard all property access. Return `[]` when clean.

### 2. `criterion` rules - rubric line items (the scored checklist)

```js
{
  kind: 'criterion',
  id: 'CRA-05',
  category: 'cra',
  label: 'Coordinated vulnerability disclosure policy is published',
  weight: 3,                      // 1 (minor) ... 5 (essential)
  reference: 'CRA (EU) 2024/2847 Annex I Part II(5)',
  profiles: ['embedded'],         // optional gate, same semantics as finding rules
  evaluate(ctx) {
    // MUST NOT throw, even on an empty repo. Missing data => 'fail' (or 'na' if truly not applicable).
    if (!ctx.helpers.find('SECURITY.md').length) {
      return { status: 'fail', evidence: 'No SECURITY.md or disclosure policy found.',
               recommendation: 'Publish a SECURITY.md with a disclosure contact and response SLA.' };
    }
    return { status: 'pass', evidence: 'SECURITY.md present.' };
  },
}
```

`status`  is one of `pass` (full weight) | `partial` (half weight) | `fail` (0) | `na` (excluded from score).
Always include `evidence` (what was observed) and, for fail/partial, a `recommendation`.

## The `ctx` object (passed to `check`, `repoCheck`, `evaluate`)

```
ctx.repo       - { owner, name, fullName, description, branch, stars, license, topics }
ctx.profiles   - Set of active profile ids (see list below)
ctx.tree       - full repo file list: [{ path, size, type }]  (ALL files, even ones not downloaded)
ctx.files      - Map<path, file> of DOWNLOADED text files: { path, content, lines, ext, vendored }
ctx.deps       - parsed dependencies: [{ ecosystem, name, version, file, exact }]  (version may be null)
ctx.osv        - OSV.dev results or null when offline: [{ dep, vulns: [{id, aliases, summary, score, severity, fixed}] }]
ctx.findings   - all finding-rule results (available ONLY to criterion rules; they run after findings)
ctx.helpers:
  find(pattern)            - match against the FULL tree. String = case-insensitive glob
                             ('*.tf', 'SECURITY.md' matches any depth by basename when no '/',
                             '.github/workflows/*.yml' matches by path). RegExp = tested on full path.
                             Returns array of matching path strings.
  read(path)               - content of a downloaded file (case-insensitive fallback) or null
  grep(re, opts?)          - search all downloaded files: returns [{ path, line, text, match }]
                             opts: { paths: RegExp (filter file paths), includeVendored: false, max: 200 }
  anyContent(re, paths?)   - boolean fast-path of grep
  basename(path)           - last path segment
```

## Category ids (fixed - scoring.js owns weights & applicability)

| id            | Rubric category                              | Active when |
|---------------|----------------------------------------------|-------------|
| `secrets`     | Secrets & Credential Hygiene                 | always |
| `supply-chain`| Supply Chain & Known Vulnerabilities (CVE)   | always |
| `code`        | Secure Coding Practices                      | always |
| `crypto`      | Cryptography & FIPS 140-3 Alignment          | always |
| `embedded`    | Hardware & Embedded Security                 | profile `embedded` or `hardware` |
| `cloud`       | Cloud & Infrastructure Security              | profile `cloud`, `containers`, or `backend` |
| `mobile`      | Mobile Application Security                  | profile `android` or `ios` |
| `cra`         | EU Cyber Resilience Act Readiness            | always |
| `red`         | EU RED Art. 3.3(d)(e)(f) Readiness           | profile `radio` |
| `data-act`    | EU Data Act Readiness                        | profile `connected-product` |
| `vulnmgmt`    | Vulnerability Handling & Security Docs       | always |
| `gdpr`        | EU GDPR Data Protection Readiness            | always |
| `nis2`        | EU NIS2 Cybersecurity Readiness              | always |
| `dora`        | EU DORA ICT Resilience Readiness             | always |
| `misra`       | MISRA C/C++ Conformance                      | profile `native`, `embedded`, or `hardware` |

## Profile ids (set by `js/core/profiler.js`)

`embedded`, `hardware` (PCB/schematics present), `radio`, `android`, `ios`,
`web-frontend`, `backend`, `cloud`, `containers`, `desktop`, `connected-product`, `docs`,
`native` (C/C++ source files present).

## Rule id prefixes

`SEC-` secrets (core), `VM-` vulnmgmt (core), `CRY-` crypto-fips, `CODE-` code-patterns ,
`EMB-` embedded-hardware, `CLD-` cloud-iac, `MOB-` mobile, `CRA-` compliance-cra ,
`RED-` compliance-red, `DA-` compliance-dataact, `SUP-` supply-chain,
`GDPR-` compliance-gdpr, `NIS2-` compliance-nis2, `DORA-` compliance-dora, `MISRA-` code-misra.

## Severity calibration (be conservative - false positives erode trust)

- **critical** - directly exploitable or a live credential: committed cloud key/private key,
  RCE-class pattern with attacker-controlled input, known-critical CVE in a pinned dependency.
- **high** - likely vulnerability: SQL built by concatenation, `verify=False` TLS, trust-all
  TrustManager, debuggable release manifest, privileged container.
- **medium** - weakness needing context: weak hash in ambiguous context, `:latest` base image,
  missing security header config, unsigned OTA channel.
- **low** - hardening gap / best-practice deviation.
- **info** - observation, no score impact (e.g. "JTAG header present on schematic").

False-positive guidance: anchor with `\b`; require assignment/call context rather than bare
keywords; use `excludePattern` for test/example/docs paths **only when the pattern is noisy**
(committed secrets count even in test dirs - do NOT exclude there); prefer several specific
rules over one broad one. Avoid catastrophic backtracking: no nested unbounded quantifiers;
the engine scans line-by-line (lines are capped at 4 kB) unless `multiline: true`.

## Compliance citation style

Cite the instrument + the most specific unit you can defend:
- CRA: `CRA (EU) 2024/2847 Annex I Part I(2)(d)` etc.
- RED: `RED 2014/53/EU Art. 3.3(d)` + `EN 18031-1/-2/-3` where relevant.
- Data Act: `Data Act (EU) 2023/2854 Art. 3-5` etc.
- FIPS: `FIPS 140-3` with `NIST SP 800-131A` / `SP 800-57` for algorithm/key-size rules.
- CWE ids for code findings; OWASP (ASVS/MASVS/Top 10) welcome as secondary references.

## Validation

Every pack must pass: `node test/validate-pack.mjs js/rules/<pack>.js`
(schema check, regex compile, criterion smoke-run against an empty repo ctx).
