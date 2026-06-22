/* Berkner Tech Security Scanner - EU Cyber Resilience Act readiness rule pack
 *
 * Scope: CRA (EU) 2024/2847 Annex I Part I (essential product properties),
 * Annex II (information and instructions to the user), and Art. 13/14 readiness.
 * Annex I Part II (vulnerability handling: SECURITY.md, SBOM, dependency
 * automation, CI scanning, release signing) is owned by the vulnmgmt pack and
 * is deliberately NOT duplicated here.
 */
(function (g) {
  'use strict';
  const BT = (g.BTScan = g.BTScan || {});
  BT.rules = BT.rules || {};

  const P1 = function (letter) { return 'CRA (EU) 2024/2847 Annex I Part I(2)(' + letter + ')'; };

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
  function at(h) { return h && h.path ? (h.path + (h.line ? ':' + h.line : '')) : ''; }
  function ids(list, n) {
    const out = [];
    for (const f of list.slice(0, n || 3)) out.push((f && f.ruleId) ? f.ruleId : '?');
    return out.join(', ');
  }

  BT.rules.complianceCra = [

    // =====================================================================
    // Annex I Part I - essential cybersecurity properties of the product
    // =====================================================================
    {
      kind: 'criterion', id: 'CRA-01', category: 'cra', weight: 5,
      label: 'Made available without known exploitable vulnerabilities (Part I(2)(a))',
      reference: P1('a') + ': no known exploitable vulnerabilities at release',
      evaluate(ctx) {
        const relevant = findingsOf(ctx).filter(f => f && (f.category === 'secrets' || f.category === 'supply-chain'));
        const crit = relevant.filter(f => f.severity === 'critical');
        const high = relevant.filter(f => f.severity === 'high');
        let osvCrit = 0, osvAny = 0;
        if (ctx && Array.isArray(ctx.osv)) {
          for (const r of ctx.osv) {
            const vulns = (r && Array.isArray(r.vulns)) ? r.vulns : [];
            osvAny += vulns.length;
            for (const v of vulns) {
              if (v && (v.severity === 'critical' || (typeof v.score === 'number' && v.score >= 9))) osvCrit++;
            }
          }
        }
        if (crit.length || osvCrit) {
          return {
            status: 'fail',
            evidence: crit.length + ' critical secrets/supply-chain finding(s)' + (crit.length ? ' (' + ids(crit) + ')' : '') + (osvCrit ? ' and ' + osvCrit + ' known critical CVE(s) in dependencies (OSV)' : '') + '. The product would ship with known exploitable vulnerabilities.',
            recommendation: 'Remediate every critical finding before release: rotate/revoke exposed credentials and upgrade dependencies with known critical CVEs. The CRA prohibits making products available with known exploitable vulnerabilities.',
          };
        }
        if (high.length || osvAny) {
          return {
            status: 'partial',
            evidence: high.length + ' high-severity secrets/supply-chain finding(s)' + (high.length ? ' (' + ids(high) + ')' : '') + (osvAny ? '; OSV reports ' + osvAny + ' known vulnerability record(s) in dependencies' : '') + '.',
            recommendation: 'Triage and fix high-severity findings and patch dependencies with known CVEs; document any accepted residual risk in the CRA technical documentation (Annex VII).',
          };
        }
        const osvNote = (ctx && Array.isArray(ctx.osv)) ? 'OSV reported no known vulnerabilities in parsed dependencies.' : 'OSV data unavailable (offline scan); dependency CVE status not confirmed.';
        return { status: 'pass', evidence: 'No critical/high secrets or supply-chain findings. ' + osvNote };
      },
    },
    {
      kind: 'criterion', id: 'CRA-02', category: 'cra', weight: 4,
      label: 'Secure-by-default configuration (Part I(2)(b))',
      reference: P1('b') + ': secure by default configuration',
      evaluate(ctx) {
        const credRe = /(default[ _-]?(password|credential|login|pin)|hardcoded (password|credential)|factory (password|credential))/i;
        const cred = findingsOf(ctx).filter(f => f && credRe.test(String(f.title || '')));
        if (cred.length) {
          return {
            status: 'fail',
            evidence: cred.length + ' default/hardcoded-credential finding(s) (' + ids(cred) + '). The shipped configuration is not secure by default.',
            recommendation: 'Eliminate default and hardcoded credentials; provision per-device unique credentials or force a credential change at first use, and ship with the most restrictive configuration enabled.',
          };
        }
        const doc = docHit(ctx, /(secure[- ]by[- ]default|secure defaults?|default[- ](deny|closed)|no default (password|credentials)|disabled by default|unique (password|credential)s? per (device|unit)|(change|set) [^.\n]{0,30}password [^.\n]{0,20}first (boot|login|use|run))/i);
        if (doc) return { status: 'pass', evidence: 'No default-credential findings; secure-by-default posture documented at ' + at(doc) + '.' };
        return {
          status: 'partial',
          evidence: 'No default-credential findings detected, but the secure-by-default posture is not documented anywhere.',
          recommendation: 'Document the default configuration (services disabled by default, no default passwords, least-privilege defaults) in the README or a hardening guide so users and assessors can verify Part I(2)(b).',
        };
      },
    },
    {
      kind: 'criterion', id: 'CRA-03', category: 'cra', weight: 5,
      label: 'Security update mechanism exists (Part I(2)(c))',
      reference: P1('c') + ': vulnerabilities addressable through security updates, automatic where appropriate',
      evaluate(ctx) {
        const code = codeHit(ctx, /(esp_https_ota|esp_ota_(begin|write|end|set_boot_partition)|ArduinoOTA|httpUpdate|\bUpdate\.begin|mcuboot|mcumgr|swupdate|\brauc\b|\bmender\b|hawkbit|\bfwup\b|dfu[-_]?util|aws_iot_jobs|aws_ota_agent|azure_device_update|autoUpdater|electron-updater|update-electron-app|WinSparkle|Squirrel\.(Windows|Mac)|sparkle-project|\bself[-_]?update)/i);
        const dep = depMatch(ctx, /electron-updater|update-electron-app|react-native-code-push|expo-updates|capacitor-updater|tauri-plugin-updater/i);
        if (code || dep) {
          return { status: 'pass', evidence: 'Update mechanism evidence: ' + (code ? at(code) : 'dependency "' + dep + '"') + '.' };
        }
        const doc = docHit(ctx, /\b(over[- ]the[- ]air|OTA updat|firmware updat|security updat|automatic(ally)? updat|auto[- ]updat|update (mechanism|channel|process|policy)|software updat)/i);
        if (doc) {
          return {
            status: 'partial',
            evidence: 'Updates are described in documentation (' + at(doc) + ') but no updater/OTA implementation was found in the code.',
            recommendation: 'Implement (or link to) the actual update delivery mechanism (OTA agent, package/app-store channel, or auto-updater) and enable automatic security updates by default with user opt-out where appropriate.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No OTA/updater code, updater dependency, or documented update mechanism found.',
          recommendation: 'Provide a security update mechanism (e.g. mcuboot/Mender/RAUC for firmware, electron-updater/store channels for apps, package-registry releases for libraries) and document how users receive security fixes. This is a core CRA obligation.',
        };
      },
    },
    {
      kind: 'criterion', id: 'CRA-04', category: 'cra', weight: 4,
      label: 'Protection from unauthorized access: authentication/access control (Part I(2)(d))',
      reference: P1('d') + ': authentication, identity and access management',
      evaluate(ctx) {
        const dep = depMatch(ctx, /passport|jsonwebtoken|next-auth|oauth|openid|keycloak|omniauth|spring-security|flask-login|flask-security|django-allauth|authlib|pyjwt|firebase[-_]?auth|okta|auth0|node-jose|python-jose|(^|\W)devise($|\W)/i);
        const code = codeHit(ctx, /(passport\.authenticate|jwt\.verify|@PreAuthorize|@Secured\b|\blogin_required\b|before_action\s+:authenticate|authenticate_user!|\bcheck_password\b|\bverify_password\b|\bisAuthenticated\b|\bensureAuthenticated\b|OAuth2PasswordBearer|HTTPBasicAuth|\[Authorize\]|\brequire_auth\b)/);
        if (dep || code) {
          return { status: 'pass', evidence: 'Access-control evidence: ' + (dep ? 'auth dependency "' + dep + '"' : '') + (dep && code ? ' and ' : '') + (code ? 'auth code at ' + at(code) : '') + '.' };
        }
        const doc = docHit(ctx, /\b(authenticat|authoriz|access control|RBAC|role[- ]based access)/i);
        if (doc) {
          return {
            status: 'partial',
            evidence: 'Authentication/authorization is mentioned in documentation (' + at(doc) + ') but no auth library or auth code was detected.',
            recommendation: 'Back the documented access-control model with implementation evidence: adopt a maintained auth library (Passport/Spring Security/Devise/flask-login or platform IAM) rather than ad-hoc checks.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No authentication/authorization library, code, or documentation detected.',
          recommendation: 'Add authentication and role-based authorization for all management and data interfaces (e.g. OAuth2/OIDC via a maintained library), and document the access-control model.',
        };
      },
    },
    {
      kind: 'criterion', id: 'CRA-05', category: 'cra', weight: 4,
      label: 'Confidentiality: encryption in transit and at rest (Part I(2)(e))',
      reference: P1('e') + ': protect confidentiality of stored/transmitted data (state of the art encryption)',
      evaluate(ctx) {
        const transitRe = /\b(TLSv1[._]?[23]|tls\.createServer|https\.createServer|ssl_context|SSLContext|create_default_context|WiFiClientSecure|BearSSL|mbedtls_ssl|wolfSSL|esp_tls|requireTLS|force_ssl|ssl_redirect|sslmode\s*=\s*(require|verify-(ca|full))|Strict-Transport-Security|SECURE_SSL_REDIRECT)/i;
        const restRe = /\b(AES[-_]?(128|192|256)|encrypt(ed|ion)?[-_ ]?at[-_ ]?rest|sqlcipher|EncryptedSharedPreferences|EncryptedFile|DPAPI|AndroidKeyStore|SecKeychain|nvs_encryption|flash_encrypt|LUKS|dm-crypt|fscrypt|pgcrypto|AESGCM|aes_gcm|Fernet|age-encryption)/i;
        // TLS cipher-suite identifiers (ECDHE-RSA-AES256-GCM-SHA384, TLS_AES_128_GCM_SHA256,
        // ssl_ciphers ...) contain "AES256" etc. but are transport config, not at-rest evidence.
        const cipherSuiteLine = /(ECDHE|ssl_ciphers|cipher[ _-]?suites?|TLS_(AES|CHACHA)|AES(128|192|256)[-_](GCM|CBC|CCM)[-_]SHA)/i;
        const transit = codeHit(ctx, transitRe) || docHit(ctx, /\b(TLS 1\.[23]|enforces? (TLS|HTTPS)|all (traffic|connections?) [^.\n]{0,40}encrypt)/i);
        const rest = filteredHit(ctx, restRe, CODE_PATHS, cipherSuiteLine) || docHit(ctx, /encrypt(ed|ion)[^.\n]{0,25}at[- ]rest/i);
        if (transit && rest) {
          return { status: 'pass', evidence: 'Encryption in transit (' + at(transit) + ') and at rest (' + at(rest) + ') both evidenced.' };
        }
        if (transit || rest) {
          const have = transit ? 'in transit (' + at(transit) + ')' : 'at rest (' + at(rest) + ')';
          const missing = transit ? 'at rest' : 'in transit';
          return {
            status: 'partial',
            evidence: 'Encryption evidence found ' + have + ', but no evidence of encryption ' + missing + '.',
            recommendation: 'Add encryption ' + missing + ' for security-relevant data: TLS 1.2+ for all remote interfaces, and platform storage encryption (Keychain/Keystore, NVS/flash encryption, disk or column encryption) for stored secrets and personal data.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No evidence of TLS usage or at-rest encryption in code, configuration, or documentation.',
          recommendation: 'Encrypt security-relevant data in transit (TLS 1.2+, certificate validation on) and at rest (AES-256/platform key stores), and document both in the user information per Annex II.',
        };
      },
    },
    {
      kind: 'criterion', id: 'CRA-06', category: 'cra', weight: 3,
      label: 'Integrity protection: signed/verified updates, artifacts or checksums (Part I(2)(f))',
      reference: P1('f') + ': protect integrity of data, commands, programs and configuration',
      evaluate(ctx) {
        // NOTE: .sig/.asc/.minisig release-signature artifacts and cosign/GPG *signing*
        // are owned by vulnmgmt VM-09; this criterion covers the VERIFICATION side
        // (secure boot, image/update verification, published checksums).
        const code = codeHit(ctx, /(secure[-_ ]?boot|verify[-_]?(signature|image|firmware)|signature[-_]?(check|valid|verif)|ed25519_verify|crypto_sign_(open|verify)|RSA_verify|mbedtls_pk_verify|gpg --verify|cosign verify|sha256sum (-c|--check)|esp_secure_boot|dm-verity|avb_slot_verify|vbmeta)/i);
        const sigFiles = findPaths(ctx, /\.(sha256|sha512)$|(^|\/)(sha256sums?|sha512sums?|checksums?)(\.txt)?$/i);
        if (code || sigFiles.length) {
          return { status: 'pass', evidence: 'Integrity verification evidence: ' + (code ? at(code) : 'checksum artifact "' + sigFiles[0] + '"') + '.' };
        }
        const doc = docHit(ctx, /\b(signed (firmware|updates?|releases?|images?|binaries)|verify (the )?(signature|checksum|integrity)|code[- ]signing|checksums? (are )?(published|provided))/i);
        if (doc) {
          return {
            status: 'partial',
            evidence: 'Integrity/signing is described in documentation (' + at(doc) + ') but no verification code or checksum/signature artifacts were found.',
            recommendation: 'Ship the verification side: publish checksums/signatures with releases and verify signatures before applying updates (secure boot / signed-image verification on devices).',
          };
        }
        return {
          status: 'fail',
          evidence: 'No update/artifact signature verification, secure boot, or published checksums detected.',
          recommendation: 'Sign updates and release artifacts and verify them before installation (e.g. mcuboot image signing or ed25519 verification on devices; cosign/GPG plus SHA-256 checksum files for software releases).',
        };
      },
    },
    {
      kind: 'criterion', id: 'CRA-07', category: 'cra', weight: 2,
      label: 'Data minimization documented (Part I(2)(g))',
      reference: P1('g') + ': process only data that is adequate, relevant and necessary',
      evaluate(ctx) {
        const strong = filteredHit(ctx,
          /(data minimi[sz]ation|minimi[sz]e[sd]? (the )?(data|collection)|only (collects?|stores?|processes?) [^.\n]{0,40}(necessary|needed|required)|no (personal data|telemetry|tracking|analytics)|telemetry [^.\n]{0,25}opt[- ]?(in|out)|privacy by design)/i,
          DOC_PATHS, /\b(not yet|TODO|TBD|to be (done|added|addressed|written)|planned)\b/i);
        if (strong) return { status: 'pass', evidence: 'Data-minimization statement found at ' + at(strong) + '.' };
        const pfile = findPaths(ctx, /(^|\/)(privacy([-_.][^/]*)?|data[-_]?protection[^/]*)\.(md|rst|txt|adoc)$/i);
        if (pfile.length) {
          return {
            status: 'partial',
            evidence: 'Privacy documentation present (' + pfile[0] + ') but it does not state a data-minimization principle.',
            recommendation: 'State explicitly which data the product collects and why, and commit to processing only what is necessary for the intended purpose (Part I(2)(g)).',
          };
        }
        return {
          status: 'fail',
          evidence: 'No privacy documentation or data-minimization statement found.',
          recommendation: 'Document what data (including telemetry) the product collects, the purpose for each item, and confirm that collection is limited to what is necessary. This is required CRA evidence even when no personal data is processed.',
        };
      },
    },
    {
      kind: 'criterion', id: 'CRA-08', category: 'cra', weight: 2,
      label: 'Availability and resilience: rate limiting / DoS protection (Part I(2)(h))',
      reference: P1('h') + ': protect availability of essential functions, incl. resilience against DoS',
      evaluate(ctx) {
        const dep = depMatch(ctx, /express-rate-limit|rate-limiter-flexible|rack-attack|django-ratelimit|flask-limiter|bucket4j|resilience4j|hystrix|bottleneck|slowapi|express-slow-down/i);
        const code = codeHit(ctx, /\b(rate[-_ ]?limit|throttl(e|ing|er)|circuit[- ]?breaker|limit_req|RateLimiter|leaky[- ]?bucket|token[- ]?bucket|watchdog_(reset|feed|init)|esp_task_wdt|brownout)/i);
        if (dep || code) {
          return { status: 'pass', evidence: 'Resilience evidence: ' + (dep ? 'dependency "' + dep + '"' : 'code/config at ' + at(code)) + '.' };
        }
        const doc = docHit(ctx, /\b(denial[- ]of[- ]service|DoS protection|rate[- ]limit|load shedding|fail[- ]?over|resilience)\b/i);
        if (doc) {
          return {
            status: 'partial',
            evidence: 'Availability/DoS protections mentioned in documentation (' + at(doc) + ') but not evidenced in code or configuration.',
            recommendation: 'Implement the documented protections: request rate limiting on exposed endpoints, timeouts/circuit breakers on outbound calls, and watchdog/brownout recovery on devices.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No rate limiting, throttling, circuit breakers, or watchdog/recovery mechanisms detected.',
          recommendation: 'Add rate limiting to network-facing endpoints (e.g. express-rate-limit, rack-attack, nginx limit_req) and recovery mechanisms (watchdog timers on embedded targets) to preserve essential functions under attack.',
        };
      },
    },
    {
      kind: 'criterion', id: 'CRA-09', category: 'cra', weight: 1,
      label: 'Minimizes negative impact on other devices and networks (Part I(2)(i))',
      reference: P1('i') + ': minimize negative impact on availability of services of other devices/networks',
      evaluate(ctx) {
        const doc = docHit(ctx, /\b(network (impact|load|friendly|footprint)|bandwidth (limit|cap|usage|throttl)|exponential backoff|congestion|amplification|broadcast storm|multicast filter|rate[- ]limits? (outbound|upstream|egress))/i);
        if (doc) return { status: 'pass', evidence: 'Network-impact considerations documented at ' + at(doc) + '.' };
        const code = codeHit(ctx, /\b(exponential[-_ ]?backoff|backoff[-_ ]?(factor|multiplier|interval|ms|seconds)|retry[-_ ]?(backoff|delay)|with[-_ ]?jitter)\b/i);
        if (code) {
          return {
            status: 'partial',
            evidence: 'Retry backoff/jitter implemented (' + at(code) + ') but network-impact behavior is not documented.',
            recommendation: 'Document how the product limits its impact on shared networks (backoff with jitter, bandwidth caps, no amplification of broadcast traffic) in the user information.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No documentation or code evidence of limiting impact on other devices/networks (backoff, bandwidth caps, congestion control).',
          recommendation: 'Use exponential backoff with jitter for reconnects/retries, cap outbound bandwidth where feasible, and document this behavior. Part I(2)(i) asks manufacturers to avoid degrading other systems.',
        };
      },
    },
    {
      kind: 'criterion', id: 'CRA-10', category: 'cra', weight: 3,
      label: 'Attack surface limited: no legacy/debug services exposed (Part I(2)(j))',
      reference: P1('j') + ': limit attack surfaces, including external interfaces',
      evaluate(ctx) {
        const titleRe = /(telnet|\bftp\b|tftp|rlogin|\brsh\b|debug (port|interface|service|mode)|\buart\b|\bjtag\b|\badb\b|debuggable|insecure service|open (port|service))/i;
        const fs = findingsOf(ctx).filter(f => f && titleRe.test(String(f.title || '') + ' ' + String(f.ruleId || '')));
        const bad = fs.filter(f => f.severity === 'critical' || f.severity === 'high');
        if (bad.length) {
          return {
            status: 'fail',
            evidence: bad.length + ' high/critical attack-surface finding(s) (' + ids(bad) + '). Legacy or debug services are exposed.',
            recommendation: 'Remove or disable telnet/FTP/debug services in production builds, close unused ports, and gate diagnostic interfaces behind authentication, then re-scan.',
          };
        }
        // Skip lines that DISABLE/REMOVE the service (hardening scripts, "telnet_server: false").
        const negated = /\b(disabled?|disables?|removed?|removes?|purged?|uninstall(ed|s)?|stop(ped|s)?|deny|denied|don'?t|never|not|no longer|avoid)\b|=\s*["']?(n|no|false|off|0)\b|:\s*["']?(false|no|off)\b/i;
        const direct = filteredHit(ctx, /(\b(in\.)?telnetd\b|\b(vs|pro)?ftpd\b|\btftpd\b|CONFIG_TELNET=y|CONFIG_FTP=y|enable[-_]telnet|telnet_server)/i, CODE_PATHS, negated);
        if (direct) {
          return {
            status: 'fail',
            evidence: 'Legacy plaintext service enabled in code/configuration at ' + at(direct) + '.',
            recommendation: 'Replace telnet/FTP with SSH/SFTP or remove the service entirely; plaintext management services are an unjustifiable attack surface under the CRA.',
          };
        }
        if (fs.length) {
          return {
            status: 'partial',
            evidence: fs.length + ' lower-severity attack-surface finding(s) (' + ids(fs) + ').',
            recommendation: 'Review and close the flagged interfaces (debug ports, UART/JTAG access, broad service exposure) for production configurations.',
          };
        }
        return { status: 'pass', evidence: 'No telnet/FTP/debug-service exposures detected by scan rules or direct configuration checks.' };
      },
    },
    {
      kind: 'criterion', id: 'CRA-11', category: 'cra', weight: 2,
      label: 'Exploitation mitigations: hardening flags / sandboxing (Part I(2)(k))',
      reference: P1('k') + ': reduce the impact of incidents using exploitation mitigation mechanisms',
      evaluate(ctx) {
        const native = findPaths(ctx, /\.(c|cc|cpp|cxx|ino)$/i).length > 0;
        const container = findPaths(ctx, /(^|\/)(dockerfile[^/]*|docker-compose[^/]*\.ya?ml)$/i).length > 0;
        if (!native && !container) {
          return { status: 'na', evidence: 'No native (C/C++) sources or container runtime configuration detected; binary exploitation mitigations are out of scope for this codebase.' };
        }
        const code = codeHit(ctx, /(-fstack-protector|_FORTIFY_SOURCE|-fPIE\b|(^|[\s"'=])-pie\b|-Wl,-z,relro|-Wl,-z,now|\bRELRO\b|stack[- ]?canary|CONFIG_STACKPROTECTOR|\bseccomp\b|AppArmor|SELinux|no-new-privileges|readOnlyRootFilesystem|cap_drop|CapabilityBoundingSet|ProtectSystem|pledge\s*\(|unveil\s*\()/i);
        if (code) return { status: 'pass', evidence: 'Exploit-mitigation/hardening evidence at ' + at(code) + '.' };
        const doc = docHit(ctx, /\b(ASLR|stack protector|exploit mitigation|sandbox(ing|ed)?|hardening)\b/i);
        if (doc) {
          return {
            status: 'partial',
            evidence: 'Hardening is mentioned in documentation (' + at(doc) + ') but no compiler hardening flags or sandbox configuration were found.',
            recommendation: 'Enable the mitigations in the build/runtime: -fstack-protector-strong, -D_FORTIFY_SOURCE=2, PIE + full RELRO for native code; seccomp/no-new-privileges/read-only rootfs for containers.',
          };
        }
        return {
          status: 'fail',
          evidence: (native ? 'Native code present' : 'Container configuration present') + ' but no hardening flags (stack protector/FORTIFY/PIE/RELRO) or sandboxing (seccomp/AppArmor/cap_drop) detected.',
          recommendation: 'Add compiler hardening flags to the native build and/or sandbox container workloads (drop capabilities, no-new-privileges, read-only root filesystem) to limit the blast radius of a successful exploit.',
        };
      },
    },
    {
      kind: 'criterion', id: 'CRA-12', category: 'cra', weight: 2,
      label: 'Security-relevant logging and monitoring (Part I(2)(l))',
      reference: P1('l') + ': record and monitor relevant internal activity, with user opt-out',
      evaluate(ctx) {
        const event = codeHit(ctx, /(audit[-_ ]?(log|trail)|security[-_ ]?(event|log)|\bSIEM\b|fail2ban|auditd|\blog(ger|ging)?[.\w]{0,20}\s*\(.{0,80}(fail(ed|ure)?\s+(login|auth)|(login|sign[- ]?in|authenticat\w*|authori[sz]ation)\s+(fail|attempt|denied|error|reject)|invalid (credential|password)|unauthori[sz]ed|access denied))/i);
        if (event) return { status: 'pass', evidence: 'Security-event logging evidence at ' + at(event) + '.' };
        const doc = docHit(ctx, /(audit (log|trail)|security log|logs? security[- ]relevant)/i);
        const logDep = depMatch(ctx, /winston|pino|bunyan|log4j|log4net|logback|slf4j|structlog|loguru|serilog|nlog|logrus|monolog/i);
        if (doc || logDep) {
          return {
            status: 'partial',
            evidence: doc ? 'Audit/security logging documented (' + at(doc) + ') but no security-event logging found in code.' : 'Logging framework present ("' + logDep + '") but no security-relevant events (auth failures, access denials) appear to be logged.',
            recommendation: 'Log security-relevant events (failed logins, privilege changes, configuration changes, update installs) with timestamps, and document how users can access (and opt out of) this logging.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No security-event logging, audit-trail code, or logging documentation detected.',
          recommendation: 'Add structured logging of security-relevant activity (authentication failures, access denials, configuration/update events) and describe the capability in the user documentation per Part I(2)(l).',
        };
      },
    },
    {
      kind: 'criterion', id: 'CRA-13', category: 'cra', weight: 1,
      label: 'Secure data and settings removal (factory reset / account deletion) (Part I(2)(m))',
      reference: P1('m') + ': secure and easy permanent removal of data and settings',
      evaluate(ctx) {
        const re = /\b(factory[ _-]?reset|wipe[ _-]?(data|device|config)|erase[ _-]?(flash|nvs|config|user[ _-]?data|all[ _-]?(data|settings))|delete[ _-]?(my[ _-]?)?account|account[ _-]?deletion|nvs_flash_erase|right to erasure|secure[ _-]?(erase|wipe)|data[ _-]?deletion)/i;
        const code = codeHit(ctx, re);
        if (code) return { status: 'pass', evidence: 'Data-removal capability implemented at ' + at(code) + '.' };
        const doc = docHit(ctx, re);
        if (doc) {
          return {
            status: 'partial',
            evidence: 'Data removal (factory reset / account deletion) is documented (' + at(doc) + ') but no implementation evidence was found.',
            recommendation: 'Implement and test the removal path: a factory reset that erases user data and credentials on devices, or a self-service account/data deletion flow in applications.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No factory-reset, data-wipe, or account-deletion capability found in code or documentation.',
          recommendation: 'Provide a user-accessible way to permanently remove all user data and settings (factory reset erasing flash/NVS on devices; delete-account flow in apps) as required by Part I(2)(m).',
        };
      },
    },

    // =====================================================================
    // Annex II - information and instructions to the user
    // =====================================================================
    {
      kind: 'criterion', id: 'CRA-14', category: 'cra', weight: 2,
      label: 'User instructions cover setup and secure use (Annex II(8))',
      reference: 'CRA (EU) 2024/2847 Annex II(8): instructions for secure commissioning, use and decommissioning',
      evaluate(ctx) {
        const readmes = findPaths(ctx, /(^|\/)readme(\.(md|rst|txt|adoc))?$/i);
        const docsDir = findPaths(ctx, /(^|\/)docs?\//i);
        if (!readmes.length && !docsDir.length) {
          return { status: 'fail', evidence: 'No README or docs/ directory found.', recommendation: 'Add user documentation covering installation/commissioning, secure configuration, how updates are installed, and secure decommissioning (Annex II(8)).' };
        }
        const setup = docHit(ctx, /\b(installation|getting started|quick[- ]?start|how to (install|run|set ?up)|configuration|prerequisites|usage)\b/i);
        const sec = docHit(ctx, /\b(security (considerations|configuration|guidance|hardening|best practices|recommendations|model)|hardening (guide|recommendations)|secure (deployment|installation|configuration|setup)|threat model)\b/i);
        if (setup && sec) return { status: 'pass', evidence: 'Setup instructions (' + at(setup) + ') and security guidance (' + at(sec) + ') both present.' };
        if (setup || sec) {
          return {
            status: 'partial',
            evidence: setup ? 'Setup instructions present (' + at(setup) + ') but no security guidance for users.' : 'Security guidance present (' + at(sec) + ') but no setup/commissioning instructions.',
            recommendation: setup ? 'Add a security section to the user documentation: secure initial configuration, how updates are applied, and secure decommissioning.' : 'Add setup/commissioning instructions so users can install and configure the product securely.',
          };
        }
        return {
          status: 'fail',
          evidence: 'Documentation exists but contains neither setup instructions nor security guidance.',
          recommendation: 'Write user-facing instructions covering installation, secure configuration, the update process, and decommissioning, the minimum Annex II(8) content.',
        };
      },
    },
    {
      kind: 'criterion', id: 'CRA-15', category: 'cra', weight: 3,
      label: 'Support period / end-of-life policy stated (Art. 13(8), Annex II(7))',
      reference: 'CRA (EU) 2024/2847 Art. 13(8) & Annex II(7): support period (expected to be at least 5 years)',
      evaluate(ctx) {
        // NB: no bare "support(ed) through" - "community support through GitHub/Discord" is common benign prose.
        const strong = docHit(ctx, /(end[- ]of[- ](life|support)|support(ed)?[ -](period|until|window|lifetime)|security (updates?|support|fixes)[^.\n]{0,50}(until|at least|through|\d{4}|years)|support policy|maintained until|LTS until)/i);
        if (strong) return { status: 'pass', evidence: 'Support-period/EOL statement found at ' + at(strong) + '.' };
        const weak = docHit(ctx, /supported versions/i);
        if (weak) {
          return {
            status: 'partial',
            evidence: 'A supported-versions table exists (' + at(weak) + ') but no explicit support period or end-of-support date is stated.',
            recommendation: 'State the support period explicitly (e.g. "security updates provided until <date>" or "for at least 5 years from release"); CRA Art. 13(8) expects a minimum 5-year support period unless the product lifetime is shorter.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No support period, end-of-life, or supported-versions statement found anywhere in the documentation.',
          recommendation: 'Publish a support policy stating how long security updates will be provided (Art. 13(8): at least 5 years unless the expected product lifetime is shorter) and the end-of-support date per Annex II(7).',
        };
      },
    },
    {
      kind: 'criterion', id: 'CRA-16', category: 'cra', weight: 1,
      label: 'Intended purpose of the product documented (Annex II(4))',
      reference: 'CRA (EU) 2024/2847 Annex II(4): intended purpose and essential functionalities',
      evaluate(ctx) {
        const readmes = findPaths(ctx, /(^|\/)readme(\.[^/]+)?$/i)
          .sort((a, b) => a.split('/').length - b.split('/').length || a.length - b.length); // prefer root README
        const desc = (ctx && ctx.repo && typeof ctx.repo.description === 'string' && ctx.repo.description.trim().length >= 20) ? ctx.repo.description.trim() : null;
        const content = readmes.length ? readFile(ctx, readmes[0]) : '';
        const explicit = /\b(intended (use|purpose|audience)|designed (for|to)|use[- ]cases?|purpose of this)\b/i.test(content) || !!docHit(ctx, /\b(intended (use|purpose|audience)|use[- ]cases?)\b/i);
        if (readmes.length && (explicit || content.replace(/\s+/g, ' ').length >= 300)) {
          return { status: 'pass', evidence: readmes[0] + ' describes the project' + (explicit ? ' with an explicit intended-purpose/use-case statement.' : ' in sufficient detail to establish the intended purpose.') };
        }
        if (readmes.length || desc) {
          return {
            status: 'partial',
            evidence: readmes.length ? readmes[0] + ' exists but is too thin to establish the intended purpose.' : 'Only a short repository description is available; no README.',
            recommendation: 'Expand the README with the product\'s intended purpose, essential functionalities, and security-relevant usage assumptions (Annex II(4)).',
          };
        }
        return {
          status: 'fail',
          evidence: 'No README and no repository description. The intended purpose is undocumented.',
          recommendation: 'Add a README stating what the product is for, its essential functionality, and its intended operating environment.',
        };
      },
    },

    // =====================================================================
    // Art. 14 - reporting of actively exploited vulnerabilities
    // =====================================================================
    {
      kind: 'criterion', id: 'CRA-17', category: 'cra', weight: 2,
      label: 'Process for reporting actively exploited vulnerabilities (Art. 14)',
      reference: 'CRA (EU) 2024/2847 Art. 14: 24h early warning to the CSIRT/ENISA for actively exploited vulnerabilities',
      evaluate(ctx) {
        // Bare "ENISA"/"early warning" mentions (ENISA guideline citations, earthquake
        // early-warning systems, ...) are not an Art. 14 process - require notification context.
        const strong = docHit(ctx, /\bactively exploited\b|\b(notif\w*|report(ing|ed)?|inform|alert\w*)\b[^.\n]{0,80}\b(CSIRT|ENISA)\b|\b(CSIRT|ENISA)\b[^.\n]{0,80}\b(notif\w*|report\w*|inform\w*|alert\w*|warn\w*)\b|early[- ]warning[^.\n]{0,60}\b(vulnerab|CSIRT|ENISA)/i);
        if (strong) return { status: 'pass', evidence: 'Art. 14-style regulator notification process referenced at ' + at(strong) + '.' };
        const secFiles = findPaths(ctx, /(^|\/)security\.(md|rst|txt)$/i);
        const content = secFiles.length ? readFile(ctx, secFiles[0]) : '';
        if (content && /(incident (response|reporting|notification)|escalation (process|path)|coordinated disclosure|security advisor(y|ies))/i.test(content)) {
          return {
            status: 'partial',
            evidence: secFiles[0] + ' describes an incident/disclosure process but does not address regulator notification for actively exploited vulnerabilities.',
            recommendation: 'Extend the process for Art. 14: an early warning to the designated national CSIRT and ENISA within 24 hours of becoming aware of an actively exploited vulnerability, a full notification within 72 hours, and a final report within 14 days. Reporting applies from 11 September 2026.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No documented process for handling/reporting actively exploited vulnerabilities was found.',
          recommendation: 'Document an Art. 14 reporting workflow now (who decides, who notifies the CSIRT/ENISA single reporting platform, 24h/72h/14-day deadlines) because these obligations apply from 11 September 2026, before the rest of the CRA.',
        };
      },
    },

    // =====================================================================
    // Art. 13 - risk assessment in the technical documentation
    // =====================================================================
    {
      kind: 'criterion', id: 'CRA-18', category: 'cra', weight: 2,
      label: 'Cybersecurity risk assessment / threat model documented (Art. 13(2)-(3))',
      reference: 'CRA (EU) 2024/2847 Art. 13(2)-(3) & Annex VII(3): documented cybersecurity risk assessment',
      evaluate(ctx) {
        const file = findPaths(ctx, /(^|\/)(threat[-_]?model|risk[-_]?assessment|security[-_]?architecture)[^/]*\.(md|rst|txt|adoc)$/i);
        if (file.length) return { status: 'pass', evidence: 'Risk-assessment/threat-model document present: ' + file[0] + '.' };
        // "risk assessment" needs a security/threat context word ("credit risk assessment"
        // README must not pass); STRIDE is matched case-sensitively ("hit its stride" must not).
        const strong = docHit(ctx, /\b(threat[- ]model(l?ing)?|attack tree|attack surface (analysis|review)|(cyber[- ]?security|security|threat) risk assessment|risk assessment[^.\n]{0,40}\b(security|threat|attack))\b/i) || docHit(ctx, /\bSTRIDE\b/);
        if (strong) return { status: 'pass', evidence: 'Threat-modelling/risk-assessment content found at ' + at(strong) + '.' };
        const weak = docHit(ctx, /\b(security considerations|security model|security architecture)\b/i);
        if (weak) {
          return {
            status: 'partial',
            evidence: 'A security-considerations section exists (' + at(weak) + ') but no structured risk assessment or threat model.',
            recommendation: 'Produce a documented risk assessment (e.g. STRIDE threat model) covering Annex I Part I requirements and keep it updated with the product. It is mandatory technical documentation under Art. 13(3) and Annex VII(3).',
          };
        }
        return {
          status: 'fail',
          evidence: 'No threat model, risk assessment, or security-considerations documentation found.',
          recommendation: 'Create and maintain a cybersecurity risk assessment (threat model, abuse cases, residual risks). The CRA requires it during planning, design, development and maintenance, and assessors will ask for it first.',
        };
      },
    },

    // =====================================================================
    // Informational note (no score impact)
    // =====================================================================
    {
      kind: 'finding', id: 'CRA-I01', category: 'cra', severity: 'info',
      title: 'CRA application timeline and conformity-assessment classification apply to this product',
      profiles: ['embedded', 'hardware', 'connected-product'],
      compliance: ['CRA (EU) 2024/2847 Art. 71', 'CRA (EU) 2024/2847 Art. 14', 'CRA (EU) 2024/2847 Annex III'],
      repoCheck() {
        return [{
          message: 'This repository profiles as a product with digital elements: CRA (EU) 2024/2847 applies in full from 11 December 2027, and Art. 14 reporting obligations (24h early warning of actively exploited vulnerabilities to the designated CSIRT and ENISA) apply earlier, from 11 September 2026. If the product falls within an Annex III "important" or Annex IV "critical" class, self-assessment may not be sufficient and a notified-body conformity assessment may be required.',
        }];
      },
      remediation: 'Classify the product against CRA Annex III/IV, choose the conformity-assessment route (internal control vs. notified body), and stand up the Art. 14 reporting workflow before 11 September 2026.',
    },
  ];
})(globalThis);
