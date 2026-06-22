/* Berkner Tech Security Scanner - EU GDPR data protection readiness rule pack
 *
 * Scope: Regulation (EU) 2016/679 (General Data Protection Regulation). This is a
 * readiness checklist evaluated from repository evidence (documentation under
 * README and docs markdown plus code and configuration). The pack first determines
 * whether the repository appears to process personal data; criteria that only
 * matter for personal-data processing return status 'na' when no such processing
 * is detected, and are otherwise evaluated generously ('partial' where evidence
 * is weak). All rules use category 'gdpr'.
 */
(function (g) {
  'use strict';
  const BT = (g.BTScan = g.BTScan || {});
  BT.rules = BT.rules || {};

  const ART = function (n) { return 'GDPR (EU) 2016/679 Art. ' + n; };

  // ---- path scopes -------------------------------------------------------
  // Documentation-format files (README/docs/**/*.md and friends, including
  // extensionless README/PRIVACY/SECURITY files).
  const DOC_PATHS = /(\.(md|markdown|rst|adoc|asciidoc|txt)$)|((^|\/)(readme|privacy|security|support|notice)$)/i;
  // Source + config files (code/config evidence, excludes prose docs).
  const CODE_PATHS = /\.(c|h|cc|hh|cpp|hpp|cxx|ino|rs|go|py|rb|php|java|kt|kts|swift|m|mm|js|jsx|mjs|cjs|ts|tsx|cs|sh|bash|ps1|pl|lua|dart|scala|groovy|gradle|sql|yml|yaml|json|json5|toml|xml|tf|tfvars|hcl|conf|cfg|ini|properties|html|vue|svelte)$/i;
  const CODE_ONLY_PATHS = /\.(c|h|cc|hh|cpp|hpp|cxx|ino|rs|go|py|rb|php|java|kt|kts|swift|m|mm|js|jsx|mjs|cjs|ts|tsx|cs|sh|bash|ps1|pl|lua|dart|scala|groovy)$/i;
  const TEST_PATHS = /(^|\/)(test|tests|spec|specs|__tests__|examples?|samples?|fixtures?|mocks?|e2e|cypress)\//i;

  // ---- guarded helpers (must never throw, even on an empty/odd ctx) ------
  function findingsOf(ctx) { return ctx && Array.isArray(ctx.findings) ? ctx.findings : []; }
  function depMatch(ctx, re) {
    const ds = ctx && Array.isArray(ctx.deps) ? ctx.deps : [];
    for (const d of ds) { if (d && typeof d.name === 'string' && re.test(d.name)) return d.name; }
    return null;
  }
  function hitsOf(ctx, re, pathsRe, n) {
    try {
      const h = ctx && ctx.helpers;
      if (!h || typeof h.grep !== 'function') return [];
      return h.grep(re, { paths: pathsRe, max: n || 5 }) || [];
    } catch (e) { return []; }
  }
  function hit(ctx, re, pathsRe) {
    const r = hitsOf(ctx, re, pathsRe, 3);
    return r && r.length ? r[0] : null;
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
    try {
      const h = ctx && ctx.helpers;
      if (!h || typeof h.find !== 'function') return [];
      return h.find(re) || [];
    } catch (e) { return []; }
  }
  function at(h) { return h && h.path ? (h.path + (h.line ? ':' + h.line : '')) : ''; }
  function ids(list, n) {
    const out = [];
    for (const f of list.slice(0, n || 3)) out.push((f && f.ruleId) ? f.ruleId : '?');
    return out.join(', ');
  }

  // ---- personal-data detection ------------------------------------------
  // A boolean signal: does the repository appear to process personal data?
  // Looks for PII-ish field names, auth/user-model signals, and tracking.
  const PII_FIELD_RE = /\b(email[_ ]?address|e[-_ ]?mail|first[_ ]?name|last[_ ]?name|full[_ ]?name|phone[_ ]?number|mobile[_ ]?number|date[_ ]?of[_ ]?birth|\bdob\b|postal[_ ]?(code|address)|home[_ ]?address|street[_ ]?address|national[_ ]?id|passport[_ ]?(no|number)|social[_ ]?security|\bssn\b|tax[_ ]?id|ip[_ ]?address|geolocation|latitude|longitude)\b/i;
  const AUTH_MODEL_RE = /\b(user(s)?[_ ]?(model|table|schema|account|profile)|create[_ ]?user|register[_ ]?user|sign[_ ]?up|login|sign[_ ]?in|password[_ ]?hash|auth(entication|orization)?|session|jwt|oauth|firstName|lastName|email)\b/i;
  const TRACKING_RE = /\b(google[_ ]?analytics|\bgtag\b|\bga\(|gtm|googletagmanager|mixpanel|segment\.io|amplitude|hotjar|matomo|piwik|facebook[_ ]?pixel|fbq\(|cookie|tracking[_ ]?(id|pixel)|fingerprint(js)?)\b/i;
  const PII_DOC_RE = /\b(personal data|personally identifiable|\bpii\b|data subject|gdpr|privacy|user data|customer data|email|telephone|address)\b/i;

  function processesPersonalData(ctx) {
    try {
      if (codeHit(ctx, PII_FIELD_RE)) return true;
      if (codeHit(ctx, AUTH_MODEL_RE)) return true;
      if (hit(ctx, TRACKING_RE, CODE_PATHS)) return true;
      // Documentation-level signals (description of a data-collecting product).
      if (docHit(ctx, PII_DOC_RE)) return true;
      // Auth dependencies strongly imply user accounts (personal data).
      if (depMatch(ctx, /passport|jsonwebtoken|next-auth|oauth|openid|keycloak|omniauth|spring-security|flask-login|django-allauth|authlib|pyjwt|firebase|okta|auth0|devise|bcrypt|argon2/i)) return true;
      const desc = ctx && ctx.repo && typeof ctx.repo.description === 'string' ? ctx.repo.description : '';
      if (PII_DOC_RE.test(desc)) return true;
      return false;
    } catch (e) { return false; }
  }

  // Shared "not applicable" result when no personal data is detected.
  function naNoPersonalData(extra) {
    return {
      status: 'na',
      evidence: 'No personal-data processing detected (no PII fields, user/auth model, tracking, or privacy documentation)' + (extra ? '; ' + extra : '') + '. This GDPR criterion applies only when personal data is processed.',
    };
  }

  BT.rules.complianceGdpr = [

    // =====================================================================
    // Art. 13/14 - transparency: privacy notice present
    // =====================================================================
    {
      kind: 'criterion', id: 'GDPR-C01', category: 'gdpr', weight: 3,
      label: 'Privacy notice / privacy policy is present (Art. 13/14 transparency)',
      reference: ART('13') + ' and Art. 14: information to be provided to the data subject',
      evaluate(ctx) {
        if (!processesPersonalData(ctx)) return naNoPersonalData();
        const files = findPaths(ctx, /(^|\/)(privacy([-_.][^/]*)?|privacy[-_]?policy|privacy[-_]?notice)\.(md|markdown|rst|txt|adoc)$/i)
          .concat(findPaths(ctx, /(^|\/)privacy$/i));
        if (files.length) return { status: 'pass', evidence: 'Privacy notice document present: ' + files[0] + '.' };
        const doc = docHit(ctx, /\b(privacy (policy|notice|statement)|data protection (policy|notice)|how we (use|process|handle) (your )?(personal )?data)\b/i);
        if (doc) {
          return {
            status: 'partial',
            evidence: 'Privacy/transparency language found in documentation (' + at(doc) + ') but no dedicated privacy notice document (PRIVACY.md or privacy-policy).',
            recommendation: 'Publish a dedicated privacy notice (e.g. PRIVACY.md) covering the controller identity, purposes and legal basis of processing, recipients, retention periods, and data subject rights, as required by Art. 13/14.',
          };
        }
        return {
          status: 'fail',
          evidence: 'Personal data appears to be processed, but no privacy notice, privacy policy, or transparency documentation was found.',
          recommendation: 'Add a privacy notice (PRIVACY.md or a linked privacy policy) that states the identity of the controller, the purposes and legal basis of each processing activity, recipients, retention periods, transfers, and data subject rights, as required by Art. 13 (data collected from the subject) and Art. 14 (data obtained otherwise).',
        };
      },
    },

    // =====================================================================
    // Art. 5(1)(c)/(e) - data minimization and storage limitation
    // =====================================================================
    {
      kind: 'criterion', id: 'GDPR-C02', category: 'gdpr', weight: 3,
      label: 'Data minimization and storage limitation are documented (Art. 5(1)(c)/(e))',
      reference: ART('5(1)(c)') + ' (data minimisation) and Art. 5(1)(e) (storage limitation)',
      evaluate(ctx) {
        if (!processesPersonalData(ctx)) return naNoPersonalData();
        const reject = /\b(not yet|TODO|TBD|to be (done|added|addressed|written)|planned)\b/i;
        const minimize = filteredHit(ctx, /(data minimi[sz]ation|minimi[sz]e[sd]? (the )?(data|collection)|only (collect|store|process)[a-z]* [^.\n]{0,40}(necessary|needed|required)|collect[a-z]* only [^.\n]{0,30}(necessary|needed|required))/i, DOC_PATHS, reject);
        const retention = filteredHit(ctx, /(storage limitation|retention (period|policy|schedule)|retain[a-z]* [^.\n]{0,30}(for|up to|no longer than|days|months|years)|deleted? after [^.\n]{0,20}(days|months|years)|data (retention|lifecycle))/i, DOC_PATHS, reject);
        if (minimize && retention) return { status: 'pass', evidence: 'Data minimization (' + at(minimize) + ') and storage limitation/retention (' + at(retention) + ') both documented.' };
        if (minimize || retention) {
          const have = minimize ? 'data minimization (' + at(minimize) + ')' : 'storage limitation/retention (' + at(retention) + ')';
          const missing = minimize ? 'storage limitation (retention periods)' : 'data minimization';
          return {
            status: 'partial',
            evidence: 'Documentation states ' + have + ' but not ' + missing + '.',
            recommendation: 'Document both principles: state that only data necessary for each purpose is collected (Art. 5(1)(c)) and define retention periods after which personal data is deleted or anonymized (Art. 5(1)(e)).',
          };
        }
        return {
          status: 'fail',
          evidence: 'No documentation of data minimization or storage limitation (retention periods) was found.',
          recommendation: 'Document which personal data is collected and why, confirming collection is limited to what is necessary (Art. 5(1)(c)), and define retention periods after which the data is erased or anonymized (Art. 5(1)(e)).',
        };
      },
    },

    // =====================================================================
    // Art. 6/7 - lawful basis and consent management
    // =====================================================================
    {
      kind: 'criterion', id: 'GDPR-C03', category: 'gdpr', weight: 4,
      label: 'Lawful basis and consent management are evidenced (Art. 6/7)',
      reference: ART('6') + ' (lawfulness of processing) and Art. 7 (conditions for consent)',
      evaluate(ctx) {
        if (!processesPersonalData(ctx)) return naNoPersonalData();
        const dep = depMatch(ctx, /cookieconsent|vanilla-cookieconsent|cookiebot|onetrust|klaro|orejime|tarteaucitron|react-cookie-consent|cookie-consent|@iabtcf|usercentrics|osano/i);
        const code = codeHit(ctx, /(cookieconsent|cookiebot|onetrust|window\.klaro|tarteaucitron|consent[_ ]?(banner|manager|mode|given|granted|status|preferences?)|getConsent|setConsent|hasConsent|grantConsent|update[_ ]?consent|gtag\(['"]consent['"]|__tcfapi)/i);
        if (dep || code) {
          const ev = dep ? 'consent library "' + dep + '"' : 'consent-management code at ' + at(code);
          return { status: 'pass', evidence: 'Consent management evidenced: ' + ev + '.' };
        }
        const doc = docHit(ctx, /(lawful basis|legal basis|legitimate interest|consent (is|was|must be)|withdraw[a-z]* consent|opt[- ]?in|article 6|art\.? ?6)/i);
        if (doc) {
          return {
            status: 'partial',
            evidence: 'Lawful basis or consent is described in documentation (' + at(doc) + ') but no consent-management library or code was detected.',
            recommendation: 'Back the documented lawful basis with implementation: where consent is the basis (Art. 6(1)(a)), use a consent manager (Cookiebot, OneTrust, Klaro, or an equivalent) that records freely given, specific, informed consent and supports withdrawal as easily as granting it (Art. 7).',
          };
        }
        return {
          status: 'fail',
          evidence: 'No consent-management library or code, and no documented lawful basis for processing, was found.',
          recommendation: 'Identify and document a lawful basis for each processing activity (Art. 6). Where you rely on consent, implement a consent banner/manager that obtains specific, informed, freely given consent before non-essential processing and lets users withdraw it (Art. 7).',
        };
      },
    },

    // =====================================================================
    // Art. 25 - data protection by design and by default
    // =====================================================================
    {
      kind: 'criterion', id: 'GDPR-C04', category: 'gdpr', weight: 4,
      label: 'Data protection by design and by default (Art. 25)',
      reference: ART('25') + ': data protection by design and by default',
      evaluate(ctx) {
        if (!processesPersonalData(ctx)) return naNoPersonalData();
        const doc = docHit(ctx, /(privacy[- ]by[- ]design|data protection by design|privacy[- ]by[- ]default|private by default|default[- ](private|deny|closed|opt[- ]?out)|pseudonym|anonymi[sz]ation|minimi[sz]e[sd]? data)/i);
        const code = codeHit(ctx, /(privacy[_-]?by[_-]?design|default[_-]?(private|opt[_-]?out)|pseudonymi[sz]e|anonymi[sz]e|data[_-]?minimi[sz])/i);
        if (doc && code) return { status: 'pass', evidence: 'Privacy-by-design documented (' + at(doc) + ') and reflected in code (' + at(code) + ').' };
        if (doc || code) {
          const ev = doc ? 'documentation (' + at(doc) + ')' : 'code (' + at(code) + ')';
          return {
            status: 'partial',
            evidence: 'Privacy-by-design/default evidence found in ' + ev + ' but not corroborated by both documentation and implementation.',
            recommendation: 'Document and implement privacy by design and by default: minimize the personal data collected, default the most privacy-protective settings on (least sharing, no optional tracking), and apply pseudonymization where feasible (Art. 25).',
          };
        }
        return {
          status: 'fail',
          evidence: 'No evidence of privacy by design or privacy-by-default (default-private settings, pseudonymization, data minimization) in code or documentation.',
          recommendation: 'Adopt data protection by design and by default: build in minimization and pseudonymization from the start, and ship with the most privacy-protective configuration enabled by default so that personal data is not made accessible beyond what is necessary (Art. 25).',
        };
      },
    },

    // =====================================================================
    // Art. 30 - records of processing activities (RoPA)
    // =====================================================================
    {
      kind: 'criterion', id: 'GDPR-C05', category: 'gdpr', weight: 2,
      label: 'Records of processing activities (RoPA) documented (Art. 30)',
      reference: ART('30') + ': records of processing activities',
      evaluate(ctx) {
        if (!processesPersonalData(ctx)) return naNoPersonalData();
        const file = findPaths(ctx, /(^|\/)(ropa|records?[-_]of[-_]processing|processing[-_]?(activities|register|record))[^/]*\.(md|markdown|rst|txt|adoc|csv|json|ya?ml)$/i);
        if (file.length) return { status: 'pass', evidence: 'Records of processing activities document present: ' + file[0] + '.' };
        const doc = docHit(ctx, /(records? of processing|processing (activities|register|inventory)|\bropa\b|data (processing )?(inventory|register|map(ping)?)|categories of (data subjects?|personal data))/i);
        if (doc) {
          return {
            status: 'partial',
            evidence: 'Processing-records language found in documentation (' + at(doc) + ') but no dedicated RoPA document.',
            recommendation: 'Maintain a structured record of processing activities (Art. 30) listing each purpose, categories of data subjects and personal data, recipients, transfers, retention periods, and the security measures applied.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No records of processing activities (RoPA) document or processing inventory was found.',
          recommendation: 'Create and maintain a record of processing activities (Art. 30) covering the purposes of processing, categories of data subjects and personal data, recipients, any international transfers, retention periods, and a general description of the technical and organizational security measures.',
        };
      },
    },

    // =====================================================================
    // Art. 32 - security of processing (encryption, pseudonymization)
    // =====================================================================
    {
      kind: 'criterion', id: 'GDPR-C06', category: 'gdpr', weight: 5,
      label: 'Security of processing: encryption and pseudonymization of personal data (Art. 32)',
      reference: ART('32') + ': security of processing (encryption, pseudonymisation, confidentiality)',
      evaluate(ctx) {
        if (!processesPersonalData(ctx)) return naNoPersonalData();
        // Cross-check secrets/crypto findings: a plaintext-credential or weak-crypto
        // finding undermines the security-of-processing posture.
        const cryptoFails = findingsOf(ctx).filter(f => f && (f.category === 'crypto') && (f.severity === 'high' || f.severity === 'critical'));
        const transitRe = /\b(TLSv1[._]?[23]|https\.createServer|tls\.createServer|SSLContext|create_default_context|requireTLS|force_ssl|ssl_redirect|sslmode\s*=\s*(require|verify-(ca|full))|Strict-Transport-Security|SECURE_SSL_REDIRECT|https:\/\/)/i;
        const restRe = /\b(AES[-_]?(128|192|256)|encrypt(ed|ion)?[-_ ]?at[-_ ]?rest|sqlcipher|EncryptedSharedPreferences|EncryptedFile|AndroidKeyStore|pgcrypto|AESGCM|aes_gcm|Fernet|LUKS|dm-crypt|fscrypt)\b/i;
        const pseudoRe = /\b(pseudonymi[sz]e[sd]?|pseudonymi[sz]ation|anonymi[sz]e[sd]?|anonymi[sz]ation|hash(ed|ing)?[_ ]?(the )?(email|identifier|user[_ ]?id|pii|personal)|tokeni[sz]e[sd]? (the )?(email|pii|identifier)|bcrypt|argon2|scrypt|pbkdf2)\b/i;
        const transit = codeHit(ctx, transitRe) || docHit(ctx, /\b(TLS 1\.[23]|enforces? (TLS|HTTPS)|encrypt[a-z]* in transit|all (traffic|connections?) [^.\n]{0,40}encrypt)/i);
        const rest = codeHit(ctx, restRe) || docHit(ctx, /encrypt(ed|ion)[^.\n]{0,25}at[- ]rest/i);
        const pseudo = codeHit(ctx, pseudoRe) || docHit(ctx, /\b(pseudonymi[sz]|anonymi[sz]|hash[a-z]* (personal|pii|identifier))/i);
        const have = [];
        if (transit) have.push('encryption in transit (' + at(transit) + ')');
        if (rest) have.push('encryption at rest (' + at(rest) + ')');
        if (pseudo) have.push('pseudonymization/hashing (' + at(pseudo) + ')');
        if (cryptoFails.length) {
          return {
            status: 'fail',
            evidence: cryptoFails.length + ' high/critical cryptography finding(s) (' + ids(cryptoFails) + ') undermine the security of processing' + (have.length ? '; partial controls present: ' + have.join('; ') : '') + '.',
            recommendation: 'Resolve the flagged cryptography weaknesses, then ensure personal data is protected in transit (TLS 1.2+) and at rest (AES-256 or platform key stores) and that identifiers are pseudonymized or hashed where feasible (Art. 32).',
          };
        }
        if (transit && rest && pseudo) return { status: 'pass', evidence: 'Security of processing evidenced: ' + have.join('; ') + '.' };
        if (have.length >= 1) {
          return {
            status: 'partial',
            evidence: 'Partial security-of-processing controls found: ' + have.join('; ') + '.',
            recommendation: 'Strengthen the technical measures of Art. 32: encrypt personal data in transit (TLS 1.2+ with certificate validation) and at rest (AES-256 or platform key stores), and pseudonymize or hash identifiers where feasible. Document the measures and a process to regularly test their effectiveness.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No evidence of encryption in transit or at rest, or pseudonymization/hashing of personal data, was found.',
          recommendation: 'Implement appropriate technical measures under Art. 32: encrypt personal data in transit (TLS 1.2+) and at rest (AES-256 or platform key stores), pseudonymize or hash identifiers where feasible, and ensure ongoing confidentiality, integrity, availability, and resilience of processing systems.',
        };
      },
    },

    // =====================================================================
    // Art. 33/34 - personal data breach notification
    // =====================================================================
    {
      kind: 'criterion', id: 'GDPR-C07', category: 'gdpr', weight: 3,
      label: 'Personal data breach notification process documented (Art. 33/34)',
      reference: ART('33') + ' (notification to the supervisory authority) and Art. 34 (communication to the data subject)',
      evaluate(ctx) {
        if (!processesPersonalData(ctx)) return naNoPersonalData();
        const strong = docHit(ctx, /(personal data breach|data breach (notification|response|procedure|policy|plan)|breach notification|72[- ]?hour|notify[a-z]* (the )?(supervisory authority|data protection authority|\bdpa\b)|inform[a-z]* (affected )?(data subjects?|individuals?) [^.\n]{0,40}breach)/i);
        if (strong) return { status: 'pass', evidence: 'Personal data breach notification process documented at ' + at(strong) + '.' };
        const weak = docHit(ctx, /\b(incident response|incident (handling|reporting|notification)|security incident|breach)\b/i);
        if (weak) {
          return {
            status: 'partial',
            evidence: 'A general incident-response or breach reference exists (' + at(weak) + ') but it does not address the GDPR personal data breach notification duties (72-hour authority notification, data subject communication).',
            recommendation: 'Extend the incident process to cover Art. 33/34: notify the competent supervisory authority within 72 hours of becoming aware of a personal data breach, document each breach, and communicate to affected data subjects without undue delay where the breach is likely to result in a high risk to their rights and freedoms.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No personal data breach notification process or incident-response documentation was found.',
          recommendation: 'Document a personal data breach response process: detection and assessment, notification to the supervisory authority within 72 hours (Art. 33), internal breach register, and communication to affected data subjects when the breach is likely to result in a high risk (Art. 34).',
        };
      },
    },

    // =====================================================================
    // Art. 12-22 - data subject rights mechanisms
    // =====================================================================
    {
      kind: 'criterion', id: 'GDPR-C08', category: 'gdpr', weight: 4,
      label: 'Data subject rights mechanisms: access, portability, erasure, rectification (Art. 12-22)',
      reference: ART('15-20') + ': access, rectification, erasure, restriction, portability (Art. 12 modalities)',
      evaluate(ctx) {
        if (!processesPersonalData(ctx)) return naNoPersonalData();
        // Route/endpoint or function evidence of data subject request handling.
        const code = codeHit(ctx, /(["'`][A-Za-z0-9_${}\/-]{0,40}\/(export[-_]?(my[-_]?)?data|download[-_]?(my[-_]?)?data|delete[-_]?account|delete[-_]?(my[-_]?)?data|my[-_]?data|data[-_]?export|account\/delete|gdpr|dsar)\b[A-Za-z0-9_.${}?&=\/-]{0,30}["'`]|\b(export|download|delete|erase|rectif|anonymi[sz]e)_?(user|account|my|personal)?_?data\b\s*[(=:]|delete_?account\s*[(=:]|right[_ ]?to[_ ]?(be[_ ]?forgotten|erasure)|data[_ ]?subject[_ ]?request)/i);
        const doc = docHit(ctx, /(data subject (rights?|requests?)|\bdsar\b|right to (access|erasure|rectification|portability|be forgotten|object|restrict)|data portability|access (your|their) (personal )?data|delete[a-z]* (your|their) account|download (your|my) data|subject access request)/i);
        if (code && doc) return { status: 'pass', evidence: 'Data subject rights implemented (' + at(code) + ') and documented (' + at(doc) + ').' };
        if (code || doc) {
          const ev = code ? 'code (' + at(code) + ')' : 'documentation (' + at(doc) + ')';
          return {
            status: 'partial',
            evidence: 'Data subject rights evidence found in ' + ev + ' only; not corroborated by both an implemented mechanism and user-facing documentation.',
            recommendation: 'Provide and document mechanisms for the data subject rights of Art. 15-20: access and machine-readable export (portability), rectification, and erasure (right to be forgotten), and explain the request process and response timelines (Art. 12).',
          };
        }
        return {
          status: 'fail',
          evidence: 'No data subject rights mechanism (access/export, erasure, rectification) or documentation was found.',
          recommendation: 'Implement self-service or documented procedures for the data subject rights of Art. 15-20: access to their data, machine-readable export for portability (Art. 20), rectification (Art. 16), and erasure / right to be forgotten (Art. 17), and document how requests are made and handled within the Art. 12 time limits.',
        };
      },
    },

    // =====================================================================
    // Art. 28 - processor obligations / data processing agreements
    // =====================================================================
    {
      kind: 'criterion', id: 'GDPR-C09', category: 'gdpr', weight: 2,
      label: 'Processor obligations / data processing agreements documented (Art. 28)',
      reference: ART('28') + ': processor obligations and data processing agreements',
      evaluate(ctx) {
        if (!processesPersonalData(ctx)) return naNoPersonalData();
        const doc = docHit(ctx, /(data processing agreement|\bdpa\b|data processing addendum|sub[- ]?processors?|processor (agreement|obligations|contract)|article 28|art\.? ?28|third[- ]party (processors?|data processing))/i);
        if (doc) return { status: 'pass', evidence: 'Processor obligations / data processing agreement referenced at ' + at(doc) + '.' };
        return {
          status: 'fail',
          evidence: 'No data processing agreement (DPA), sub-processor list, or Art. 28 processor obligations documentation was found.',
          recommendation: 'Where third parties process personal data on your behalf (hosting, analytics, email, payment), put an Art. 28 data processing agreement in place and maintain a list of sub-processors and the safeguards that bind them.',
        };
      },
    },

    // =====================================================================
    // Art. 35 - DPIA for high-risk processing
    // =====================================================================
    {
      kind: 'criterion', id: 'GDPR-C10', category: 'gdpr', weight: 1,
      label: 'Data protection impact assessment (DPIA) for high-risk processing (Art. 35)',
      reference: ART('35') + ': data protection impact assessment',
      evaluate(ctx) {
        if (!processesPersonalData(ctx)) return naNoPersonalData();
        const file = findPaths(ctx, /(^|\/)(dpia|pia|data[-_]?protection[-_]?impact|privacy[-_]?impact)[^/]*\.(md|markdown|rst|txt|adoc)$/i);
        if (file.length) return { status: 'pass', evidence: 'DPIA document present: ' + file[0] + '.' };
        const doc = docHit(ctx, /(data protection impact assessment|\bdpia\b|privacy impact assessment|\bpia\b|high[- ]risk processing)/i);
        if (doc) {
          return {
            status: 'partial',
            evidence: 'DPIA is referenced in documentation (' + at(doc) + ') but no dedicated DPIA document was found.',
            recommendation: 'If processing is likely to result in a high risk (large-scale, sensitive data, systematic monitoring, profiling), complete and record a data protection impact assessment describing the processing, necessity and proportionality, risks, and mitigations (Art. 35).',
          };
        }
        return {
          status: 'fail',
          evidence: 'No data protection impact assessment (DPIA) document or reference was found.',
          recommendation: 'Assess whether the processing requires a DPIA under Art. 35 (high-risk, large-scale, special-category, systematic monitoring, or profiling). If so, document the assessment of necessity, proportionality, risks to data subjects, and mitigating measures.',
        };
      },
    },

    // =====================================================================
    // Art. 44-49 - international data transfer safeguards
    // =====================================================================
    {
      kind: 'criterion', id: 'GDPR-C11', category: 'gdpr', weight: 2,
      label: 'International data transfer safeguards documented (Art. 44-49)',
      reference: ART('44-49') + ': transfers of personal data to third countries',
      evaluate(ctx) {
        if (!processesPersonalData(ctx)) return naNoPersonalData();
        const doc = docHit(ctx, /(standard contractual clauses|\bsccs?\b|adequacy decision|international (data )?transfers?|data transfer (mechanism|safeguard|agreement)|cross[- ]border (data )?transfers?|binding corporate rules|\bbcrs?\b|EU[- ]US data privacy framework|transfer impact assessment)/i);
        if (doc) return { status: 'pass', evidence: 'International transfer safeguards referenced at ' + at(doc) + '.' };
        return {
          status: 'fail',
          evidence: 'No documentation of international data transfer safeguards (SCCs, adequacy, BCRs) was found.',
          recommendation: 'If personal data is transferred outside the EEA (for example cloud hosting or sub-processors in third countries), document the transfer mechanism: an adequacy decision, standard contractual clauses (SCCs), binding corporate rules, or another Art. 46 safeguard, together with any transfer impact assessment (Art. 44-49).',
        };
      },
    },

    // =====================================================================
    // Art. 37-39 - data protection officer / privacy contact
    // =====================================================================
    {
      kind: 'criterion', id: 'GDPR-C12', category: 'gdpr', weight: 1,
      label: 'Data protection officer or privacy contact designated (Art. 37-39)',
      reference: ART('37') + ' to Art. 39: designation, position, and tasks of the data protection officer',
      evaluate(ctx) {
        if (!processesPersonalData(ctx)) return naNoPersonalData();
        const dpo = docHit(ctx, /(data protection officer|\bdpo\b|privacy (officer|contact|team)|data protection contact)/i);
        const contact = docHit(ctx, /\bprivacy@[a-z0-9.-]+\.[a-z]{2,}|\bdpo@[a-z0-9.-]+\.[a-z]{2,}|\bdataprotection@[a-z0-9.-]+\.[a-z]{2,}/i);
        const securityTxt = findPaths(ctx, /(^|\/)(\.well-known\/)?security\.txt$/i);
        const securityTxtContact = securityTxt.length ? hit(ctx, /\b(privacy|dpo|dataprotection)@/i, /security\.txt$/i) : null;
        if (dpo || contact || securityTxtContact) {
          const ev = contact ? 'privacy contact email at ' + at(contact) : (securityTxtContact ? 'privacy contact in security.txt at ' + at(securityTxtContact) : 'DPO/privacy contact referenced at ' + at(dpo));
          return { status: 'pass', evidence: 'Privacy contact / DPO designated: ' + ev + '.' };
        }
        return {
          status: 'fail',
          evidence: 'No data protection officer, privacy contact, or privacy@ email address was found in documentation or security.txt.',
          recommendation: 'Designate and publish a privacy point of contact (a Data Protection Officer where Art. 37 requires one, otherwise a named privacy contact such as a privacy@ address) so that data subjects and the supervisory authority can reach you, per Art. 37-39.',
        };
      },
    },

    // =====================================================================
    // FINDINGS
    // =====================================================================

    // ---- Personal data written to logs / console ----
    {
      kind: 'finding', id: 'GDPR-001', category: 'gdpr', severity: 'medium',
      title: 'Personal data written to logs or console output', cwe: 'CWE-532',
      compliance: [ART('5(1)(f)') + ': integrity and confidentiality', ART('32') + ': security of processing'],
      filePattern: CODE_ONLY_PATHS,
      excludePattern: TEST_PATHS,
      pattern: /\b(console\.(log|info|debug|warn|error)|print(ln|f)?|System\.out\.print(ln|f)?|fmt\.Print(ln|f)?|logger?\.(info|debug|warn(ing)?|error|trace)|log\.(info|debug|warn(ing)?|error))\b[^\n;]{0,80}\b(email|e_?mail|ssn|social_?security|dob|date_?of_?birth|phone|phone_?number|national_?id|passport|credit_?card|card_?number|cardnumber|cvv)\b/i,
      remediation: 'Do not log raw personal data. Remove the identifier from the log statement or mask/hash it (for example log only a record id or a hash of the email). Personal data in logs is often retained and replicated beyond its intended scope (CWE-532).',
    },

    // ---- Personal data passed in URL query strings ----
    {
      kind: 'finding', id: 'GDPR-002', category: 'gdpr', severity: 'medium',
      title: 'Personal data passed in a URL query string', cwe: 'CWE-598',
      compliance: [ART('5(1)(f)') + ': integrity and confidentiality', ART('32') + ': security of processing'],
      filePattern: CODE_ONLY_PATHS,
      excludePattern: TEST_PATHS,
      pattern: /[?&](email|e_?mail|ssn|social_?security|dob|date_?of_?birth|phone|phone_?number|national_?id|passport|credit_?card|card_?number)=(?!\s|["'`]?\s*$)[^&"'`\s]{1,}/i,
      remediation: 'Do not place personal data in URL query strings; query strings are logged by servers, proxies, and browser history and leak via the Referer header (CWE-598). Send personal data in the request body of a POST over TLS, or use opaque identifiers.',
    },

    // ---- Committed dataset containing personal data ----
    {
      kind: 'finding', id: 'GDPR-003', category: 'gdpr', severity: 'medium',
      title: 'Committed dataset whose name suggests it contains personal data', cwe: 'CWE-359',
      compliance: [ART('5(1)(c)') + ': data minimisation', ART('5(1)(f)') + ': integrity and confidentiality'],
      repoCheck(ctx) {
        const out = [];
        try {
          const re = /(^|\/)(users?|customers?|contacts?|members?|subscribers?|clients?|patients?|employees?|leads?|emails?|mailing[-_]?list|personal[-_]?data|pii)[^/]*\.(csv|json|ndjson|xlsx?|sql|tsv)$/i;
          const exclude = /(schema|example|sample|template|fixture|seed[-_]?example|test|spec|mock|dummy|placeholder|\.lock$)/i;
          const paths = findPaths(ctx, re);
          for (const p of paths) {
            if (exclude.test(p)) continue;
            out.push({ path: p, message: 'Committed file "' + p + '" may contain a personal-data dataset (users/customers/contacts/emails).' });
          }
        } catch (e) { return []; }
        return out;
      },
      remediation: 'Verify whether this file contains real personal data. If so, remove it from the repository, purge it from git history (for example git filter-repo), and store such datasets in an access-controlled, encrypted location instead of source control. Committing real personal data conflicts with data minimisation and confidentiality (Art. 5).',
    },
  ];
})(globalThis);
