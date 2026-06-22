/* Berkner Tech Security Scanner - EU Digital Operational Resilience Act readiness rule pack
 *
 * Scope: DORA, Regulation (EU) 2022/2554, applicable from 17 January 2025 to
 * financial entities and their critical ICT third-party service providers.
 * This is a criteria-heavy readiness checklist across the five DORA pillars:
 * ICT risk management (Art. 5-16), incident management (Art. 17-23), digital
 * operational resilience testing (Art. 24-27), ICT third-party risk (Art. 28-44),
 * and information sharing (Art. 45). DORA is sector-specific to finance; when the
 * repository shows no financial-sector signal the criteria still describe the
 * expectation, so they evaluate as fail-with-guidance or partial rather than na.
 */
(function (g) {
  'use strict';
  const BT = (g.BTScan = g.BTScan || {});
  BT.rules = BT.rules || {};

  const ART = function (n) { return 'DORA (EU) 2022/2554 Art. ' + n; };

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
  function docHit(ctx, re) { return hit(ctx, re, DOC_PATHS); }
  function codeHit(ctx, re) { return hit(ctx, re, CODE_PATHS); }
  function findPaths(ctx, re) {
    try { return ctx.helpers.find(re) || []; } catch (e) { return []; }
  }
  function readFile(ctx, p) {
    try { return ctx.helpers.read(p) || ''; } catch (e) { return ''; }
  }
  function at(h) { return h && h.path ? (h.path + (h.line ? ':' + h.line : '')) : ''; }
  function ids(list, n) {
    const out = [];
    for (const f of list.slice(0, n || 3)) out.push((f && f.ruleId) ? f.ruleId : '?');
    return out.join(', ');
  }
  // First finding whose title or rule id matches the regex.
  function findingsMatching(ctx, re) {
    return findingsOf(ctx).filter(function (f) {
      return f && re.test(String(f.title || '') + ' ' + String(f.ruleId || ''));
    });
  }

  BT.rules.complianceDora = [

    // =====================================================================
    // Pillar 1 - ICT risk management framework (Art. 5-16)
    // =====================================================================
    {
      kind: 'criterion', id: 'DORA-C01', category: 'dora', weight: 4,
      label: 'ICT risk management framework documented (governance, roles, risk appetite)',
      reference: ART('5-6') + ': ICT risk management framework and internal governance',
      evaluate(ctx) {
        const file = findPaths(ctx, /(^|\/)(ict[-_]?risk|risk[-_]?management|risk[-_]?framework|governance|isms|information[-_]?security[-_]?management)[^/]*\.(md|rst|txt|adoc)$/i);
        if (file.length) return { status: 'pass', evidence: 'ICT risk management / governance document present: ' + file[0] + '.' };
        const strong = docHit(ctx, /\b(ICT risk management framework|risk management framework|risk appetite|information security management system|\bISMS\b|risk governance|governance (framework|model)|roles and responsibilit\w+)\b/i);
        if (strong) return { status: 'pass', evidence: 'ICT risk management / governance content found at ' + at(strong) + '.' };
        const weak = docHit(ctx, /\b(risk (management|register|assessment)|security governance|security policy)\b/i);
        if (weak) {
          return {
            status: 'partial',
            evidence: 'Risk or governance content is mentioned (' + at(weak) + ') but no dedicated ICT risk management framework documenting roles and risk appetite was found.',
            recommendation: 'Document an ICT risk management framework approved by the management body, defining governance, roles and responsibilities, and the risk appetite for ICT risk, per Art. 5-6.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No ICT risk management framework, governance, or risk appetite documentation found.',
          recommendation: 'Establish and document an ICT risk management framework (Art. 5-6): assign clear roles and responsibilities, have the management body approve it, and define the ICT risk appetite and tolerance.',
        };
      },
    },
    {
      kind: 'criterion', id: 'DORA-C02', category: 'dora', weight: 2,
      label: 'Inventory of ICT assets and ICT-supported business functions maintained',
      reference: ART('8') + ': identification and classification of ICT assets and business functions',
      evaluate(ctx) {
        const file = findPaths(ctx, /(^|\/)(asset[-_]?inventory|asset[-_]?register|ict[-_]?assets?|inventory|cmdb)[^/]*\.(md|rst|txt|adoc|csv|json|ya?ml)$/i);
        if (file.length) return { status: 'pass', evidence: 'ICT asset inventory artifact present: ' + file[0] + '.' };
        const doc = docHit(ctx, /\b(asset (inventory|register|management)|ICT assets?|configuration management database|\bCMDB\b|critical (business )?functions?|business[- ]?(impact|function) (analysis|mapping)|data classification)\b/i);
        if (doc) return { status: 'pass', evidence: 'Asset inventory / business-function identification documented at ' + at(doc) + '.' };
        const sbom = findPaths(ctx, /(sbom|cyclonedx|\.cdx)\.(json|xml)$|\.spdx(\.json|\.yml|\.yaml)?$/i);
        if (sbom.length) {
          return {
            status: 'partial',
            evidence: 'An SBOM is present (' + sbom[0] + ') which inventories software components, but there is no inventory of ICT assets mapped to the business functions they support.',
            recommendation: 'Extend the component inventory into an ICT asset register that maps assets to the ICT-supported business functions and classifies them by criticality, per Art. 8.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No ICT asset inventory or mapping of ICT-supported business functions found.',
          recommendation: 'Maintain an inventory of all ICT assets, classify them by criticality, and map them to the business functions they support so dependencies and concentration risk are visible (Art. 8).',
        };
      },
    },
    {
      kind: 'criterion', id: 'DORA-C03', category: 'dora', weight: 4,
      label: 'ICT protection and prevention: encryption, IAM, and network segmentation',
      reference: ART('9') + ': protection and prevention (encryption, access management, segmentation)',
      evaluate(ctx) {
        // Cross-check the scanner's own crypto / access / cloud findings as negative signal,
        // then look for positive implementation evidence.
        const cryptoIssues = findingsOf(ctx).filter(function (f) {
          return f && (f.category === 'crypto') && (f.severity === 'critical' || f.severity === 'high');
        });
        const encTransit = codeHit(ctx, /\b(TLSv1[._]?[23]|https\.createServer|SSLContext|create_default_context|requireTLS|force_ssl|sslmode\s*=\s*(require|verify-(ca|full))|Strict-Transport-Security)\b/i);
        const encRest = codeHit(ctx, /\b(AES[-_]?(128|192|256)|AESGCM|aes_gcm|sqlcipher|EncryptedSharedPreferences|AndroidKeyStore|SecKeychain|pgcrypto|Fernet|LUKS|dm-crypt|fscrypt)\b/i);
        const iam = depMatch(ctx, /passport|jsonwebtoken|next-auth|oauth|openid|keycloak|spring-security|flask-login|django-allauth|authlib|pyjwt|okta|auth0/i) ||
          codeHit(ctx, /(passport\.authenticate|jwt\.verify|@PreAuthorize|@Secured\b|\blogin_required\b|authenticate_user!|\bisAuthenticated\b|OAuth2PasswordBearer|\[Authorize\]|\bRBAC\b|role[- ]based access)/i);
        const segmentation = codeHit(ctx, /\b(network[-_ ]?segmentation|NetworkPolicy|security[-_ ]?group|aws_security_group|subnet|\bVPC\b|firewall|allowlist|deny[- ]?all|microsegmentation|VLAN)\b/i) ||
          docHit(ctx, /\b(network segmentation|segregat\w+|security zones?|micro[- ]?segmentation)\b/i);
        const pillars = [encTransit || encRest, iam, segmentation].filter(Boolean).length;
        if (cryptoIssues.length) {
          return {
            status: 'fail',
            evidence: cryptoIssues.length + ' high/critical cryptography finding(s) (' + ids(cryptoIssues) + ') undermine the protection controls required by Art. 9.',
            recommendation: 'Remediate the flagged cryptography weaknesses, then evidence the full set of Art. 9 controls: state-of-the-art encryption in transit and at rest, strong identity and access management, and network segmentation.',
          };
        }
        if (pillars >= 2) {
          const have = [];
          if (encTransit || encRest) have.push('encryption');
          if (iam) have.push('identity/access management');
          if (segmentation) have.push('network segmentation');
          return { status: 'pass', evidence: 'Protection controls evidenced: ' + have.join(', ') + '.' };
        }
        if (pillars === 1) {
          return {
            status: 'partial',
            evidence: 'Only one of the Art. 9 protection controls (encryption, IAM, network segmentation) is evidenced in the code or configuration.',
            recommendation: 'Implement and evidence all three Art. 9 controls: encryption in transit and at rest, identity and access management with least privilege, and network segmentation that isolates critical ICT systems.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No evidence of encryption, identity and access management, or network segmentation in the code or configuration.',
          recommendation: 'Deploy the Art. 9 protection and prevention controls: encrypt data in transit and at rest, enforce strong identity and access management with least privilege, and segment networks to contain incidents.',
        };
      },
    },
    {
      kind: 'criterion', id: 'DORA-C04', category: 'dora', weight: 3,
      label: 'ICT detection: anomaly detection, security monitoring and logging',
      reference: ART('10') + ': detection of anomalous activities and security monitoring',
      evaluate(ctx) {
        const dep = depMatch(ctx, /winston|pino|bunyan|log4j|log4net|logback|slf4j|structlog|loguru|serilog|nlog|logrus|monolog|opentelemetry|prometheus|datadog|sentry|elastic[-_]?apm/i);
        const code = codeHit(ctx, /(audit[-_ ]?(log|trail)|security[-_ ]?(event|monitor\w*)|\bSIEM\b|fail2ban|auditd|anomaly[-_ ]?detect\w*|intrusion[-_ ]?detect\w*|\bIDS\b|\bIPS\b|\bWAF\b|prometheus|grafana|alert(ing|manager)|\blog(ger|ging)?[.\w]{0,20}\s*\(.{0,80}(fail(ed|ure)?\s+(login|auth)|unauthori[sz]ed|access denied|invalid (credential|password)))/i);
        const ci = ctx && ctx.helpers ? (function () { try { return ctx.helpers.anyContent(/codeql|semgrep|trivy|grype|snyk|dependabot|secret[-_ ]?scan/i, /\.github\/workflows\/.*\.ya?ml$/i); } catch (e) { return false; } })() : false;
        if (code) return { status: 'pass', evidence: 'Security monitoring / anomaly detection evidence at ' + at(code) + '.' };
        if (dep || ci) {
          return {
            status: 'partial',
            evidence: dep ? 'A logging or telemetry framework is present ("' + dep + '") but no security-relevant monitoring or anomaly detection was found.' : 'Continuous scanning runs in CI but there is no runtime security monitoring or anomaly detection.',
            recommendation: 'Use the existing telemetry to detect anomalies: log and alert on security-relevant events (failed logins, access denials, configuration changes), set baselines, and route alerts to a monitored channel per Art. 10.',
          };
        }
        const doc = docHit(ctx, /\b(security monitoring|anomaly detection|intrusion detection|continuous monitoring|log management|alert(ing|s)?)\b/i);
        if (doc) {
          return {
            status: 'partial',
            evidence: 'Monitoring or anomaly detection is described in documentation (' + at(doc) + ') but no implementation evidence was found.',
            recommendation: 'Back the documented detection approach with implementation: structured security logging, anomaly thresholds, and alerting on suspicious activity (Art. 10).',
          };
        }
        return {
          status: 'fail',
          evidence: 'No anomaly detection, security monitoring, or security-event logging found in code, configuration, or documentation.',
          recommendation: 'Implement mechanisms to promptly detect anomalous activities: security event logging, monitoring of network and system activity, anomaly thresholds, and alerting, as required by Art. 10.',
        };
      },
    },

    // =====================================================================
    // Pillar 1 (cont.) - response and recovery / business continuity (Art. 11-12)
    // =====================================================================
    {
      kind: 'criterion', id: 'DORA-C05', category: 'dora', weight: 3,
      label: 'ICT business continuity, backup, and recovery procedures (RTO/RPO)',
      reference: ART('11-12') + ': response and recovery, backup and restoration, recovery objectives',
      evaluate(ctx) {
        const file = findPaths(ctx, /(^|\/)(business[-_]?continuity|continuity[-_]?plan|\bbcp\b|disaster[-_]?recovery|\bdr[-_]?plan\b|backup[-_]?(policy|procedure|plan)|recovery[-_]?plan|runbook)[^/]*\.(md|rst|txt|adoc)$/i);
        if (file.length) return { status: 'pass', evidence: 'Business continuity / recovery document present: ' + file[0] + '.' };
        const objectives = docHit(ctx, /\b(RTO\b|RPO\b|recovery time objective|recovery point objective)\b/i);
        const plan = docHit(ctx, /\b(business continuity|disaster recovery|continuity (plan|policy)|backup (and )?(restore|recovery)|restoration procedure|failover|\bDR\b plan)\b/i);
        if (plan && objectives) return { status: 'pass', evidence: 'Continuity/recovery plan (' + at(plan) + ') with recovery objectives (' + at(objectives) + ') documented.' };
        if (plan || objectives) {
          return {
            status: 'partial',
            evidence: plan ? 'A continuity or recovery plan is documented (' + at(plan) + ') but no recovery objectives (RTO/RPO) are stated.' : 'Recovery objectives are mentioned (' + at(objectives) + ') but no business continuity or backup/restoration procedure was found.',
            recommendation: 'Document a complete ICT business continuity policy: backup and restoration procedures, tested failover, and explicit recovery time and recovery point objectives (RTO/RPO) for critical functions, per Art. 11-12.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No ICT business continuity policy, backup/restoration procedure, or recovery objectives (RTO/RPO) found.',
          recommendation: 'Establish and test an ICT business continuity policy with backup and restoration procedures and defined recovery objectives (RTO/RPO) for critical functions, as required by Art. 11-12.',
        };
      },
    },

    // =====================================================================
    // Pillar 2 - ICT-related incident management (Art. 17-23)
    // =====================================================================
    {
      kind: 'criterion', id: 'DORA-C06', category: 'dora', weight: 4,
      label: 'ICT incident management process with classification of incidents',
      reference: ART('17-18') + ': ICT incident management process and classification of incidents',
      evaluate(ctx) {
        const file = findPaths(ctx, /(^|\/)(incident[-_]?(response|management|handling|plan)|\birp\b|playbook)[^/]*\.(md|rst|txt|adoc)$/i);
        const classification = docHit(ctx, /\b(incident (classification|severit\w+|categor\w+|triage|priorit\w+)|severity (levels?|matrix)|\bSEV[- ]?\d|major incident|classif\w+ (of )?incidents?)\b/i);
        const process = docHit(ctx, /\b(incident (response|management|handling)|incident response (plan|process|procedure)|escalation (process|path|procedure)|on[- ]?call)\b/i);
        if (file.length && classification) return { status: 'pass', evidence: 'Incident management document (' + file[0] + ') with incident classification (' + at(classification) + ').' };
        if (file.length || (process && classification)) {
          return { status: 'pass', evidence: 'Incident management process documented' + (file.length ? ' (' + file[0] + ')' : ' (' + at(process) + ')') + (classification ? ' with classification criteria.' : '.') };
        }
        if (process || classification) {
          return {
            status: 'partial',
            evidence: process ? 'An incident response process is described (' + at(process) + ') but incidents are not classified by severity/impact.' : 'Incident classification language exists (' + at(classification) + ') but no full incident management process is documented.',
            recommendation: 'Document a complete ICT incident management process (detection, logging, response, escalation) and classify incidents by impact using DORA criteria so major incidents can be identified, per Art. 17-18.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No ICT incident management process or incident classification scheme found.',
          recommendation: 'Establish an ICT-related incident management process that detects, logs, and responds to incidents, and classify incidents by criticality and impact per Art. 17-18 so major incidents are recognized.',
        };
      },
    },
    {
      kind: 'criterion', id: 'DORA-C07', category: 'dora', weight: 4,
      label: 'Reporting of major ICT incidents to the competent authority',
      reference: ART('19') + ': reporting of major ICT-related incidents to the competent authority',
      evaluate(ctx) {
        // Require regulator-notification context, not a bare incident-response mention.
        const strong = docHit(ctx, /\b(competent authorit\w+|supervisory authorit\w+|\bNCA\b|\bESA\b|regulator\w*|lead overseer)\b[^.\n]{0,90}\b(report\w*|notif\w*|inform\w*|submi\w*)\b|\b(report\w*|notif\w*|inform\w*|submi\w*)\b[^.\n]{0,90}\b(competent authorit\w+|supervisory authorit\w+|\bNCA\b|regulator\w*)\b|\b(initial|intermediate|final) (notification|report)\b[^.\n]{0,60}(incident|authorit)/i);
        if (strong) return { status: 'pass', evidence: 'Regulator incident-reporting process referenced at ' + at(strong) + '.' };
        const irFiles = findPaths(ctx, /(^|\/)(incident[-_]?(response|management)|security)\.(md|rst|txt)$/i);
        const content = irFiles.length ? readFile(ctx, irFiles[0]) : '';
        if (content && /(incident (response|reporting|notification)|escalation|disclosure|notify)/i.test(content)) {
          return {
            status: 'partial',
            evidence: irFiles[0] + ' describes an incident or disclosure process but does not address mandatory reporting of major incidents to the competent authority.',
            recommendation: 'Extend the process for Art. 19: report major ICT-related incidents to the competent authority using the initial, intermediate, and final notification stages within the regulatory deadlines, and identify who is responsible.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No documented process for reporting major ICT-related incidents to the competent authority found.',
          recommendation: 'Document an Art. 19 reporting workflow: who classifies an incident as major, who notifies the competent authority, and the initial, intermediate, and final report stages and their deadlines.',
        };
      },
    },

    // =====================================================================
    // Pillar 3 - digital operational resilience testing (Art. 24-27)
    // =====================================================================
    {
      kind: 'criterion', id: 'DORA-C08', category: 'dora', weight: 4,
      label: 'Digital operational resilience testing program (vulnerability assessments, scenario tests, TLPT)',
      reference: ART('24-27') + ': resilience testing program, including threat-led penetration testing',
      evaluate(ctx) {
        // CI-based security scanning is partial evidence of a testing program.
        const ci = ctx && ctx.helpers ? (function () { try { return ctx.helpers.anyContent(/codeql|semgrep|bandit|gosec|brakeman|cppcheck|sonar|snyk|trivy|grype|checkov|tfsec|\bzap\b|dependency[-_ ]?check/i, /\.github\/workflows\/.*\.ya?ml$/i); } catch (e) { return false; } })() : false;
        const tlpt = docHit(ctx, /\b(threat[- ]?led penetration test\w*|\bTLPT\b|red[- ]?team\w*|\bTIBER\b)\b/i);
        const pentest = docHit(ctx, /\b(penetration test\w*|\bpentest\w*|vulnerability assessment\w*|scenario[- ]?based test\w*|resilience test\w*|security testing program)\b/i);
        const pentestFile = findPaths(ctx, /(^|\/)(pentest|penetration[-_]?test|security[-_]?test|resilience[-_]?test|vulnerability[-_]?assessment)[^/]*\.(md|rst|txt|adoc|pdf)$/i);
        if ((pentest || pentestFile.length) && (tlpt || ci)) {
          return { status: 'pass', evidence: 'Resilience testing program evidenced' + (pentestFile.length ? ' (' + pentestFile[0] + ')' : ' (' + at(pentest) + ')') + (tlpt ? ' including threat-led penetration testing.' : ' with continuous security scanning in CI.') };
        }
        if (pentest || pentestFile.length || tlpt) {
          return {
            status: 'partial',
            evidence: 'Security testing is referenced' + (pentestFile.length ? ' (' + pentestFile[0] + ')' : tlpt ? ' (' + at(tlpt) + ')' : ' (' + at(pentest) + ')') + ' but the program is not comprehensive (vulnerability assessments plus scenario-based tests, and TLPT for significant entities).',
            recommendation: 'Establish a documented resilience testing program per Art. 24-27: regular vulnerability assessments, scenario-based and penetration tests, and threat-led penetration testing (TLPT) for significant entities, with remediation tracking.',
          };
        }
        if (ci) {
          return {
            status: 'partial',
            evidence: 'Continuous security scanning runs in CI but there is no documented resilience testing program (vulnerability assessments, scenario-based tests, or TLPT).',
            recommendation: 'Build on the CI scanning toward a full Art. 24-27 testing program: scheduled vulnerability assessments, scenario-based and penetration tests, and threat-led penetration testing (TLPT) for significant entities.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No resilience testing program, penetration testing, vulnerability assessment, or security scanning evidence found.',
          recommendation: 'Establish a digital operational resilience testing program (Art. 24-27): periodic vulnerability assessments and scenario-based tests, plus threat-led penetration testing (TLPT) every three years for significant entities, with findings tracked to closure.',
        };
      },
    },

    // =====================================================================
    // Pillar 4 - ICT third-party risk management (Art. 28-44)
    // =====================================================================
    {
      kind: 'criterion', id: 'DORA-C09', category: 'dora', weight: 3,
      label: 'Register of information on ICT third-party contractual arrangements with required provisions',
      reference: ART('28-30') + ': register of information and mandatory contractual provisions',
      evaluate(ctx) {
        const file = findPaths(ctx, /(^|\/)(third[-_]?party|vendor|supplier|register[-_]?of[-_]?information|ict[-_]?provider|outsourc\w+|sub[-_]?processor\w*)[^/]*\.(md|rst|txt|adoc|csv|json|ya?ml)$/i);
        if (file.length) return { status: 'pass', evidence: 'ICT third-party register / vendor inventory present: ' + file[0] + '.' };
        const doc = docHit(ctx, /\b(register of information|third[- ]?party (risk|register|inventory|management)|ICT (third[- ]?party|provider|service provider)|vendor (register|management|risk)|outsourcing (register|arrangement\w*)|sub[- ]?processor\w*|contractual (arrangement\w*|provision\w*))\b/i);
        if (doc) {
          return {
            status: 'partial',
            evidence: 'ICT third-party risk management is referenced (' + at(doc) + ') but no structured register of information on contractual arrangements was found.',
            recommendation: 'Maintain a register of information on all ICT third-party contractual arrangements (Art. 28) and ensure contracts include the mandatory provisions of Art. 30 (access, audit, subcontracting, exit, incident assistance).',
          };
        }
        return {
          status: 'fail',
          evidence: 'No register of ICT third-party arrangements or third-party risk management documentation found.',
          recommendation: 'Create and maintain a register of information on ICT third-party service providers and their contractual arrangements (Art. 28), and include the mandatory contractual provisions required by Art. 30.',
        };
      },
    },
    {
      kind: 'criterion', id: 'DORA-C10', category: 'dora', weight: 2,
      label: 'ICT concentration risk assessment and exit strategies for critical providers',
      reference: ART('28-29') + ': concentration risk assessment and exit strategies for critical ICT providers',
      evaluate(ctx) {
        const doc = docHit(ctx, /\b(concentration risk|exit strateg\w+|exit plan\w*|provider (lock[- ]?in|substitut\w+)|vendor lock[- ]?in|portab\w+ (of )?data|reversib\w+|transition (plan|out)|alternative (provider|supplier)s?)\b/i);
        if (doc) return { status: 'pass', evidence: 'Concentration-risk / exit-strategy content found at ' + at(doc) + '.' };
        const tpFile = findPaths(ctx, /(^|\/)(third[-_]?party|vendor|outsourc\w+)[^/]*\.(md|rst|txt|adoc)$/i);
        if (tpFile.length) {
          return {
            status: 'partial',
            evidence: 'Third-party documentation exists (' + tpFile[0] + ') but does not assess ICT concentration risk or define exit strategies for critical providers.',
            recommendation: 'Add a concentration-risk assessment (over-reliance on single providers, lock-in) and documented, tested exit strategies for critical ICT third-party providers, per Art. 28-29.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No assessment of ICT concentration risk or exit strategies for critical ICT third-party providers found.',
          recommendation: 'Assess ICT concentration risk (over-reliance on a single or substitutable provider) and document and test exit strategies, including data portability and transition plans, for critical providers (Art. 28-29).',
        };
      },
    },

    // =====================================================================
    // Pillar 5 - information and intelligence sharing (Art. 45)
    // =====================================================================
    {
      kind: 'criterion', id: 'DORA-C11', category: 'dora', weight: 1,
      label: 'Information and intelligence sharing on cyber threats',
      reference: ART('45') + ': information sharing arrangements on cyber threat information and intelligence',
      evaluate(ctx) {
        const doc = docHit(ctx, /\b(threat (intelligence|intel|sharing)|information sharing|intelligence sharing|\bISAC\b|\bISAO\b|\bMISP\b|\bSTIX\b|\bTAXII\b|indicators? of compromise|\bIoC\b|cyber threat (information|feed)s?)\b/i) ||
          codeHit(ctx, /\b(MISP|\bSTIX\b|\bTAXII\b|threat[-_ ]?intel\w*|indicators? of compromise|\bIoC\b)\b/i);
        if (doc) return { status: 'pass', evidence: 'Threat-intelligence / information-sharing reference found at ' + at(doc) + '.' };
        return {
          status: 'fail',
          evidence: 'No cyber threat information or intelligence sharing arrangements referenced.',
          recommendation: 'Participate in trusted information-sharing arrangements (e.g. a sector ISAC) to exchange cyber threat intelligence and indicators of compromise, as encouraged by Art. 45, and document how shared intelligence feeds detection.',
        };
      },
    },

    // =====================================================================
    // Cross-cutting - awareness and ICT resilience training (Art. 6(8)/13)
    // =====================================================================
    {
      kind: 'criterion', id: 'DORA-C12', category: 'dora', weight: 1,
      label: 'Security awareness programs and ICT operational resilience training',
      reference: ART('13') + ' and Art. 6(8): awareness programs and ICT security training',
      evaluate(ctx) {
        const doc = docHit(ctx, /\b(security awareness|awareness (program\w*|training)|security training|resilience training|phishing (simulation|training|awareness)|secure coding (training|guidelines?)|onboarding security)\b/i);
        if (doc) return { status: 'pass', evidence: 'Security awareness / training content found at ' + at(doc) + '.' };
        const contributing = findPaths(ctx, /(^|\/)contributing(\.(md|rst|txt))?$/i);
        if (contributing.length) {
          return {
            status: 'partial',
            evidence: 'Contributor guidance exists (' + contributing[0] + ') but it does not cover security awareness or ICT resilience training.',
            recommendation: 'Add security awareness and ICT operational resilience training for staff and contributors (secure coding guidelines, phishing awareness, incident drills), as required by Art. 13 and Art. 6(8).',
          };
        }
        return {
          status: 'fail',
          evidence: 'No security awareness program or ICT operational resilience training found.',
          recommendation: 'Establish mandatory security awareness programs and ICT operational resilience training for all staff and management, including secure coding guidance and incident exercises, per Art. 13 and Art. 6(8).',
        };
      },
    },

    // =====================================================================
    // Informational note (no score impact)
    // =====================================================================
    {
      kind: 'finding', id: 'DORA-001', category: 'dora', severity: 'info',
      title: 'DORA applies to EU financial entities and their critical ICT third-party providers from 17 January 2025',
      cwe: 'CWE-1059',
      compliance: ['DORA (EU) 2022/2554 Art. 1', 'DORA (EU) 2022/2554 Art. 2', 'DORA (EU) 2022/2554 Art. 64'],
      repoCheck() {
        return [{
          message: 'DORA, Regulation (EU) 2022/2554, applies from 17 January 2025 to financial entities (banks, insurers, investment firms, payment and crypto-asset service providers, and others listed in Art. 2) and to ICT third-party service providers that serve them, with stricter obligations for those designated critical. This readiness checklist is therefore most relevant to software that operates within, or supplies ICT services to, the EU financial sector. If this repository is not part of a financial entity or its ICT supply chain, treat the checklist as voluntary resilience guidance rather than a binding obligation.',
        }];
      },
      remediation: 'Confirm whether the product is in scope of DORA (a financial entity under Art. 2 or an ICT third-party provider serving one). If in scope, align with the ICT risk management, incident reporting, resilience testing, and third-party risk obligations and check whether the provider is likely to be designated critical.',
    },
  ];
})(globalThis);
