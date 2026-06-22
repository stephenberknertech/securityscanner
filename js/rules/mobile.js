/* Berkner Tech Security Scanner - mobile application security rule pack (Android + iOS) */
(function (g) {
  'use strict';
  const BT = (g.BTScan = g.BTScan || {});
  BT.rules = BT.rules || {};

  const CRA_ACCESS = 'CRA (EU) 2024/2847 Annex I Part I(2)(d): protection from unauthorized access';
  const CRA_CONF = 'CRA (EU) 2024/2847 Annex I Part I(2)(e): confidentiality protection (data in transit/at rest)';
  const GDPR32 = 'GDPR Art. 32: security of processing';
  const MASVS = function (id) { return 'OWASP MASVS v2 ' + id; };

  const MANIFEST = /(^|\/)AndroidManifest\.xml$/i;
  const ANDROID_SRC = /\.(java|kt)$/i;
  const IOS_SRC = /\.(swift|m|mm|h)$/i;
  // debug/instrumentation source sets legitimately relax network & debug settings
  const DEBUG_VARIANTS = /(^|\/)src\/(debug|androidTest|test)\//i;
  // trust-all stubs, secret fixtures and chatty logging are expected in test trees
  const TEST_PATHS = /(^|\/)(tests?|androidTest|sharedTest|testFixtures|[\w.-]{0,40}Tests)\//i;

  // Blank out XML comments while preserving offsets/line numbers, so commented-out
  // manifest snippets are not reported as live configuration.
  function stripXmlComments(content) {
    return content.replace(/<!--[\s\S]*?-->/g, function (c) { return c.replace(/[^\n]/g, ' '); });
  }

  // True when a preference/UserDefaults key names a credential. Long keywords are matched
  // as substrings but must not continue with a letter (avoids passwordField/tokenCount);
  // "pin" must be a standalone word segment (avoids spinner/shipping/mapping).
  function isSensitiveKey(key) {
    const k = String(key || '');
    if (/(passw(or)?d|pwd|secrets?|credentials?|api[_-]?key|private[_-]?key|tokens?)(?![a-z])/i.test(k)) return true;
    const segs = k.replace(/([a-z])([A-Z])/g, '$1 $2').split(/[^A-Za-z]+/);
    for (let i = 0; i < segs.length; i++) if (/^pins?$/i.test(segs[i])) return true;
    return false;
  }

  BT.rules.mobile = [
    // =====================================================================
    // ANDROID - manifest & network security configuration
    // =====================================================================
    {
      kind: 'finding', id: 'MOB-001', category: 'mobile', severity: 'high',
      title: 'Android application is debuggable (android:debuggable="true")', cwe: 'CWE-489',
      profiles: ['android'],
      compliance: [MASVS('MASVS-RESILIENCE-4'), CRA_ACCESS],
      filePattern: MANIFEST, excludePattern: DEBUG_VARIANTS,
      pattern: /android:debuggable\s*=\s*"true"/i,
      remediation: 'Remove android:debuggable="true" from the manifest. Release builds with debugging enabled allow any device user to attach a debugger, dump heap (including credentials), and invoke app components via run-as. Let the build system set this flag for debug variants only.',
    },
    {
      kind: 'finding', id: 'MOB-002', category: 'mobile', severity: 'medium',
      title: 'Auto backup enabled for app data (android:allowBackup="true")', cwe: 'CWE-530',
      profiles: ['android'],
      compliance: [MASVS('MASVS-STORAGE-2'), GDPR32],
      filePattern: MANIFEST, excludePattern: DEBUG_VARIANTS,
      pattern: /android:allowBackup\s*=\s*"true"/i,
      remediation: 'Set android:allowBackup="false", or keep backup enabled but exclude sensitive files via android:dataExtractionRules (API 31+) / android:fullBackupContent. Unrestricted backups expose tokens and databases through adb backup (pre-12) and cloud/device-to-device transfers.',
    },
    {
      kind: 'finding', id: 'MOB-003', category: 'mobile', severity: 'high',
      title: 'Cleartext HTTP traffic globally enabled (android:usesCleartextTraffic="true")', cwe: 'CWE-319',
      profiles: ['android'],
      compliance: [MASVS('MASVS-NETWORK-1'), CRA_CONF],
      filePattern: MANIFEST, excludePattern: DEBUG_VARIANTS,
      pattern: /android:usesCleartextTraffic\s*=\s*"true"/i,
      remediation: 'Remove android:usesCleartextTraffic="true" and serve all endpoints over TLS. If a specific legacy host requires HTTP, scope an exception to that single domain in a network security config instead of disabling protection app-wide.',
    },
    {
      kind: 'finding', id: 'MOB-004', category: 'mobile', severity: 'medium',
      title: 'Exported component without permission protection', cwe: 'CWE-926',
      profiles: ['android'],
      compliance: [MASVS('MASVS-PLATFORM-1'), CRA_ACCESS],
      filePattern: MANIFEST, excludePattern: DEBUG_VARIANTS,
      check(file) {
        const out = [];
        try {
          const raw = (file && typeof file.content === 'string') ? file.content : '';
          if (!raw || raw.indexOf('<') === -1) return out;
          const content = stripXmlComments(raw); // ignore commented-out components
          const tagRe = /<(activity|activity-alias|service|receiver|provider)\b[^>]{0,3000}>/g;
          let m, n = 0;
          while ((m = tagRe.exec(content)) && n++ < 200) {
            const tag = m[0];
            const kind = m[1];
            if (!/android:exported\s*=\s*"true"/i.test(tag)) continue;
            if (/android:(permission|readPermission|writePermission)\s*=/i.test(tag)) continue;
            // skip launcher/home activities - they must be exported and unprotected
            let body = '';
            if (!/\/>\s*$/.test(tag)) {
              const close = content.indexOf('</' + kind, tagRe.lastIndex);
              body = close > -1 ? content.slice(tagRe.lastIndex, close) : content.slice(tagRe.lastIndex, tagRe.lastIndex + 4000);
            }
            if (/android\.intent\.category\.(LAUNCHER|HOME)/.test(body)) continue;
            const nameM = tag.match(/android:name\s*=\s*"([^"]{1,200})"/i);
            const line = content.slice(0, m.index).split('\n').length;
            out.push({
              line: line,
              excerpt: tag.replace(/\s+/g, ' ').slice(0, 200),
              message: 'Exported ' + kind + (nameM ? ' "' + nameM[1] + '"' : '') + ' is reachable by any app on the device without an android:permission requirement',
            });
          }
        } catch (e) { /* never throw */ }
        return out;
      },
      remediation: 'Set android:exported="false" on components that other apps do not need, or guard them with android:permission (signature protection level for internal IPC). Exported activities/services/receivers/providers are a primary entry point for intent-based attacks and confused-deputy data theft.',
    },
    {
      kind: 'finding', id: 'MOB-005', category: 'mobile', severity: 'low',
      title: 'minSdkVersion below 23 (Android < 6.0 supported)',
      profiles: ['android'],
      compliance: [MASVS('MASVS-CODE-1'), CRA_ACCESS],
      filePattern: /(^|\/)(AndroidManifest\.xml|build\.gradle|build\.gradle\.kts|libs\.versions\.toml)$/i,
      check(file) {
        const out = [];
        try {
          const lines = (file && Array.isArray(file.lines)) ? file.lines : [];
          const re = /(?:android:minSdkVersion\s*=\s*"(\d{1,2})"|\bminSdk(?:Version)?\s*(?:=|\(|\s)\s*"?(\d{1,2})\b)/;
          for (let i = 0; i < lines.length && i < 8000; i++) {
            const line = lines[i];
            if (typeof line !== 'string' || line.length > 4096) continue;
            if (/^\s*(\/\/|\/\*|\*|#|<!--)/.test(line)) continue; // changelog-style comments about old minSdk
            const m = re.exec(line);
            if (!m) continue;
            const v = parseInt(m[1] || m[2], 10);
            if (v > 0 && v < 23) {
              out.push({ line: i + 1, excerpt: line.trim(), message: 'minSdkVersion ' + v + ' allows installs on Android versions without runtime permissions, mandated full-disk encryption, or hardware-backed Keystore hardening' });
            }
          }
        } catch (e) { /* never throw */ }
        return out;
      },
      remediation: 'Raise minSdkVersion to 23 or higher. Devices below API 23 miss runtime permissions, fingerprint/Keystore APIs, and years of WebView/TLS patches; supporting them forces insecure fallback paths into the codebase.',
    },
    {
      kind: 'finding', id: 'MOB-006', category: 'mobile', severity: 'high',
      title: 'Network security config base-config permits cleartext traffic', cwe: 'CWE-319',
      profiles: ['android'],
      compliance: [MASVS('MASVS-NETWORK-1'), CRA_CONF],
      filePattern: /\.xml$/i, excludePattern: DEBUG_VARIANTS,
      multiline: true,
      pattern: /<base-config[^>]{0,300}cleartextTrafficPermitted\s*=\s*"true"/i,
      remediation: 'Set cleartextTrafficPermitted="false" on the <base-config> (the default on API 28+). If one legacy host genuinely needs HTTP, wrap the exception in a <domain-config> limited to that host rather than the <base-config>.',
    },
    {
      kind: 'finding', id: 'MOB-029', category: 'mobile', severity: 'low',
      title: 'Network security config permits cleartext traffic for specific domains', cwe: 'CWE-319',
      profiles: ['android'],
      compliance: [MASVS('MASVS-NETWORK-1'), CRA_CONF],
      filePattern: /\.xml$/i, excludePattern: DEBUG_VARIANTS,
      check(file) {
        const out = [];
        try {
          const raw = (file && typeof file.content === 'string') ? file.content : '';
          if (!raw || raw.indexOf('cleartextTrafficPermitted') === -1) return out;
          const content = stripXmlComments(raw);
          const re = /<domain-config[^>]{0,300}cleartextTrafficPermitted\s*=\s*"true"[^>]{0,300}>/gi;
          let m, n = 0;
          while ((m = re.exec(content)) && n++ < 20) {
            const close = content.indexOf('</domain-config', re.lastIndex);
            const body = content.slice(re.lastIndex, close > -1 ? close : re.lastIndex + 4000);
            const domains = [];
            const dre = /<domain[^>]{0,120}>\s*([^<\s]{1,200})\s*</g;
            let dm;
            while ((dm = dre.exec(body)) && domains.length < 20) domains.push(dm[1]);
            // loopback/emulator-only exceptions are a deliberate dev convenience, not a finding
            const allLocal = domains.length > 0 &&
              domains.every(function (d) { return /^(localhost|127\.0\.0\.1|0\.0\.0\.0|10\.0\.2\.2)$/i.test(d) || /\.local$/i.test(d); });
            if (allLocal) continue;
            const line = content.slice(0, m.index).split('\n').length;
            out.push({
              line: line,
              excerpt: m[0].replace(/\s+/g, ' ').slice(0, 200),
              message: 'Cleartext HTTP permitted for domain(s): ' + (domains.slice(0, 3).join(', ') || 'unspecified'),
            });
          }
        } catch (e) { /* never throw */ }
        return out;
      },
      remediation: 'Migrate the excepted domains to HTTPS and remove the cleartextTrafficPermitted="true" <domain-config>. Each remaining exception is a standing interception window for that host. Track it with an owner and an expiry date.',
    },
    {
      kind: 'finding', id: 'MOB-007', category: 'mobile', severity: 'medium',
      title: 'Network security config trusts user-installed CA certificates', cwe: 'CWE-295',
      profiles: ['android'],
      compliance: [MASVS('MASVS-NETWORK-1'), CRA_CONF],
      filePattern: /\.xml$/i, excludePattern: DEBUG_VARIANTS,
      check(file) {
        const out = [];
        try {
          const raw = (file && typeof file.content === 'string') ? file.content : '';
          if (!raw || raw.indexOf('certificates') === -1) return out;
          const content = stripXmlComments(raw);
          // <certificates src="user"/> inside <debug-overrides> only applies to debuggable
          // builds and is the documented, legitimate pattern - do not flag it.
          const ranges = [];
          const doRe = /<debug-overrides[\s>]/gi;
          let dm;
          while ((dm = doRe.exec(content)) && ranges.length < 20) {
            const close = content.indexOf('</debug-overrides', dm.index);
            ranges.push([dm.index, close === -1 ? content.length : close]);
          }
          const re = /<certificates\s[^>]{0,120}\bsrc\s*=\s*"user"/gi;
          let m, n = 0;
          while ((m = re.exec(content)) && n++ < 20) {
            const idx = m.index;
            let inDebug = false;
            for (let i = 0; i < ranges.length; i++) if (idx > ranges[i][0] && idx < ranges[i][1]) { inDebug = true; break; }
            if (inDebug) continue;
            const line = content.slice(0, idx).split('\n').length;
            out.push({ line: line, excerpt: m[0].replace(/\s+/g, ' ').slice(0, 200) });
          }
        } catch (e) { /* never throw */ }
        return out;
      },
      remediation: 'Remove <certificates src="user"/> from the release trust anchors. Trusting user-added CAs lets anyone who can social-engineer a profile install (or any on-device MITM proxy) intercept all app TLS traffic. Keep it only in a <debug-overrides> block.',
    },
    // =====================================================================
    // ANDROID - Java/Kotlin TLS, WebView, storage, logging, SQL
    // =====================================================================
    {
      kind: 'finding', id: 'MOB-008', category: 'mobile', severity: 'high',
      title: 'TrustManager with empty checkServerTrusted (accepts any certificate)', cwe: 'CWE-295',
      profiles: ['android'],
      compliance: [MASVS('MASVS-NETWORK-1'), CRA_CONF],
      filePattern: ANDROID_SRC, excludePattern: TEST_PATHS,
      multiline: true,
      pattern: /\bcheckServerTrusted\s*\([^)]{0,300}\)[^{};]{0,160}\{\s*(?:return\s*;?\s*)?\}/,
      remediation: 'Delete the no-op TrustManager. An empty checkServerTrusted disables all certificate validation and makes every TLS connection trivially interceptable. Use the platform default trust, and if a private CA is needed, declare it in a network security config or build an SSLContext from that CA only.',
    },
    {
      kind: 'finding', id: 'MOB-009', category: 'mobile', severity: 'high',
      title: 'Hostname verification disabled via allow-all verifier constant', cwe: 'CWE-295',
      profiles: ['android'],
      compliance: [MASVS('MASVS-NETWORK-1'), CRA_CONF],
      filePattern: ANDROID_SRC, excludePattern: TEST_PATHS,
      pattern: /\bALLOW_ALL_HOSTNAME_VERIFIER\b|\bAllowAllHostnameVerifier\b|\bNullHostnameVerifier\b/,
      remediation: 'Remove the allow-all hostname verifier. Accepting any hostname lets an attacker present a valid certificate for a different domain and intercept traffic. Use the default verifier; never override it to bypass certificate/host mismatches.',
    },
    {
      kind: 'finding', id: 'MOB-010', category: 'mobile', severity: 'high',
      title: 'Custom HostnameVerifier unconditionally returns true', cwe: 'CWE-295',
      profiles: ['android'],
      compliance: [MASVS('MASVS-NETWORK-1'), CRA_CONF],
      filePattern: ANDROID_SRC, excludePattern: TEST_PATHS,
      multiline: true,
      pattern: /\bverify\s*\([^)]{0,160}\bSSLSession\b[^)]{0,80}\)[^{};=]{0,40}(?:\{\s*return\s+true\s*;?\s*\}|=\s*true\b)|HostnameVerifier\s*\{[^}]{0,60}->\s*true\s*\}/,
      remediation: 'Remove the verifier that returns true for every host. It nullifies TLS identity checks. If a server presents a certificate for the wrong name, fix the server certificate instead of bypassing verification in the client.',
    },
    {
      kind: 'finding', id: 'MOB-011', category: 'mobile', severity: 'info',
      title: 'JavaScript enabled in WebView',
      profiles: ['android'],
      compliance: [MASVS('MASVS-PLATFORM-2')],
      filePattern: ANDROID_SRC, excludePattern: TEST_PATHS,
      pattern: /setJavaScriptEnabled\s*\(\s*true\s*\)|\.javaScriptEnabled\s*=\s*true/,
      remediation: 'Enable JavaScript only for WebViews that genuinely need it, load only trusted HTTPS origins, and avoid combining it with file access or JavaScript bridges. If the WebView renders static/local content, leave JavaScript disabled (the default).',
    },
    {
      kind: 'finding', id: 'MOB-012', category: 'mobile', severity: 'medium',
      title: 'WebView combines JavaScript with file access', cwe: 'CWE-200',
      profiles: ['android'],
      compliance: [MASVS('MASVS-PLATFORM-2'), CRA_ACCESS],
      filePattern: ANDROID_SRC, excludePattern: TEST_PATHS,
      check(file) {
        const out = [];
        try {
          const content = (file && typeof file.content === 'string') ? file.content : '';
          if (!content) return out;
          const js = /setJavaScriptEnabled\s*\(\s*true|\bjavaScriptEnabled\s*=\s*true/;
          const fa = /setAllowFileAccess(FromFileURLs)?\s*\(\s*true|setAllowUniversalAccessFromFileURLs\s*\(\s*true|\ballowFileAccess(FromFileURLs)?\s*=\s*true|\ballowUniversalAccessFromFileURLs\s*=\s*true/;
          if (!js.test(content) || !fa.test(content)) return out;
          const lines = Array.isArray(file.lines) ? file.lines : content.split('\n');
          for (let i = 0; i < lines.length; i++) {
            const line = lines[i];
            if (typeof line === 'string' && line.length <= 4096 && fa.test(line)) {
              out.push({ line: i + 1, excerpt: line.trim(), message: 'WebView enables both JavaScript and file access, so script in a file:// context can read and exfiltrate app-private files' });
              break;
            }
          }
        } catch (e) { /* never throw */ }
        return out;
      },
      remediation: 'Disable setAllowFileAccess / setAllowFileAccessFromFileURLs / setAllowUniversalAccessFromFileURLs (false is the modern default) when JavaScript is enabled. Serve local assets through WebViewAssetLoader over https://appassets.androidplatform.net instead of file:// URLs.',
    },
    {
      kind: 'finding', id: 'MOB-013', category: 'mobile', severity: 'medium',
      title: 'JavaScript-to-native bridge exposed (addJavascriptInterface)', cwe: 'CWE-749',
      profiles: ['android'],
      compliance: [MASVS('MASVS-PLATFORM-2'), CRA_ACCESS],
      filePattern: ANDROID_SRC, excludePattern: TEST_PATHS,
      pattern: /\.addJavascriptInterface\s*\(/,
      remediation: 'Expose a bridge only to fully trusted, HTTPS-pinned content; annotate only the minimal methods with @JavascriptInterface and validate every argument. On devices below API 17 this interface allows remote code execution via reflection. Prefer WebMessageListener/postMessage channels.',
    },
    {
      kind: 'finding', id: 'MOB-014', category: 'mobile', severity: 'high',
      title: 'World-readable/writable storage mode used', cwe: 'CWE-732',
      profiles: ['android'],
      compliance: [MASVS('MASVS-STORAGE-1'), CRA_ACCESS, GDPR32],
      filePattern: ANDROID_SRC, excludePattern: TEST_PATHS,
      pattern: /\bMODE_WORLD_(READABLE|WRITEABLE)\b/,
      remediation: 'Replace MODE_WORLD_READABLE/MODE_WORLD_WRITEABLE with MODE_PRIVATE (the world modes are removed from modern APIs and throw on API 24+, but still execute on older devices). Share data deliberately via a permission-protected ContentProvider or FileProvider.',
    },
    {
      kind: 'finding', id: 'MOB-015', category: 'mobile', severity: 'medium',
      title: 'Credential written to plaintext SharedPreferences', cwe: 'CWE-922',
      profiles: ['android'],
      compliance: [MASVS('MASVS-STORAGE-1'), GDPR32, CRA_CONF],
      filePattern: ANDROID_SRC, excludePattern: TEST_PATHS,
      check(file) {
        const out = [];
        try {
          const content = (file && typeof file.content === 'string') ? file.content : '';
          if (!content || content.indexOf('putString') === -1) return out;
          // EncryptedSharedPreferences in the same file => writes are likely encrypted
          if (/EncryptedSharedPreferences/.test(content)) return out;
          const re = /\.putString(?:Set)?\s*\(\s*"([^"]{1,80})"/;
          const lines = Array.isArray(file.lines) ? file.lines : content.split('\n');
          for (let i = 0; i < lines.length; i++) {
            const line = lines[i];
            if (typeof line !== 'string' || line.length > 4096) continue;
            const m = re.exec(line);
            if (m && isSensitiveKey(m[1])) out.push({ line: i + 1, excerpt: line.trim() });
          }
        } catch (e) { /* never throw */ }
        return out;
      },
      remediation: 'Store secrets in EncryptedSharedPreferences (androidx.security.crypto with a Keystore-backed MasterKey) or directly in the Android Keystore. Plain SharedPreferences XML is readable on rooted devices, via backups, and through any path-traversal or run-as exposure.',
    },
    {
      kind: 'finding', id: 'MOB-016', category: 'mobile', severity: 'medium',
      title: 'Sensitive value written to Android log output', cwe: 'CWE-532',
      profiles: ['android'],
      compliance: [MASVS('MASVS-STORAGE-2'), GDPR32],
      filePattern: ANDROID_SRC, excludePattern: TEST_PATHS,
      pattern: /\b(Log|Timber)\.(v|d|i|w|e|wtf)\s*\([^)\n]{0,120}(?:\+\s*[\w.]{0,40}(passw(or)?d|pwd|token|secret|credential|api_?key)s?(?![a-z])|\$\{?\s*[\w.]{0,40}(passw(or)?d|pwd|token|secret|credential|api_?key)s?(?![a-z]))/i,
      remediation: 'Never log credentials, tokens, or secrets. Logcat is shared with every app holding READ_LOGS on older devices, persists in bug reports/ANR traces, and leaks through crash-reporting SDKs. Strip these statements and route diagnostics through a logger that redacts sensitive fields and is disabled in release builds.',
    },
    {
      kind: 'finding', id: 'MOB-017', category: 'mobile', severity: 'high',
      title: 'SQL built by string concatenation passed to rawQuery/execSQL', cwe: 'CWE-89',
      profiles: ['android'],
      compliance: [MASVS('MASVS-CODE-4'), CRA_ACCESS],
      filePattern: ANDROID_SRC, excludePattern: TEST_PATHS,
      check(file) {
        const out = [];
        try {
          const lines = (file && Array.isArray(file.lines)) ? file.lines : [];
          const callRe = /\.(rawQuery|execSQL|compileStatement)\s*\(/;
          const CONST = /^[A-Z][A-Z0-9_.]*$/; // ALL_CAPS identifiers are compile-time schema constants, not input
          for (let i = 0; i < lines.length && i < 8000; i++) {
            const line = lines[i];
            if (typeof line !== 'string' || line.length > 4096) continue;
            const cm = callRe.exec(line);
            if (!cm) continue;
            const rest = line.slice(cm.index);
            let dynamic = null;
            // Java/Kotlin concatenation: "... " + identifier
            const concatRe = /"\s*\+\s*([A-Za-z_$][\w.]*)/g;
            let m;
            while ((m = concatRe.exec(rest))) {
              if (!CONST.test(m[1])) { dynamic = m[1]; break; }
            }
            if (!dynamic) {
              // Kotlin string interpolation inside the SQL literal: "... $id" / "... ${expr}"
              const strM = /"((?:[^"\\]|\\.){0,300})"/.exec(rest);
              if (strM) {
                const interpRe = /\$\{?\s*([A-Za-z_][\w.]*)/g;
                while ((m = interpRe.exec(strM[1]))) {
                  if (!CONST.test(m[1])) { dynamic = m[1]; break; }
                }
              }
            }
            if (dynamic) {
              out.push({
                line: i + 1, excerpt: line.trim(),
                message: 'SQL passed to ' + cm[1] + ' is built with dynamic value "' + dynamic + '". Use bound parameters',
              });
            }
          }
        } catch (e) { /* never throw */ }
        return out;
      },
      remediation: 'Use parameterized queries: pass selection arguments via the rawQuery selectionArgs array ("?" placeholders) or use Room with bound parameters. Concatenated input reaching SQLite enables data theft and tampering, and exported ContentProviders make this remotely reachable by other apps.',
    },
    {
      kind: 'finding', id: 'MOB-018', category: 'mobile', severity: 'low',
      title: 'WebView loads a cleartext http:// URL', cwe: 'CWE-319',
      profiles: ['android'],
      compliance: [MASVS('MASVS-NETWORK-1'), CRA_CONF],
      filePattern: ANDROID_SRC, excludePattern: TEST_PATHS,
      pattern: /\.loadUrl\s*\(\s*"http:\/\/(?!localhost|127\.0\.0\.1|10\.0\.2\.2)/i,
      remediation: 'Load WebView content over HTTPS. Cleartext pages can be modified in transit, and an injected script runs with whatever bridge/cookie access the WebView has been granted.',
    },
    {
      kind: 'finding', id: 'MOB-019', category: 'mobile', severity: 'high',
      title: 'Android signing keystore credentials hardcoded in build files', cwe: 'CWE-798',
      profiles: ['android'],
      compliance: [CRA_ACCESS, 'FIPS 140-3 / NIST SP 800-57: key management'],
      filePattern: /(^|\/)(build\.gradle|build\.gradle\.kts|gradle\.properties)$/i,
      check(file) {
        const out = [];
        try {
          const path = (file && typeof file.path === 'string') ? file.path : '';
          const lines = (file && Array.isArray(file.lines)) ? file.lines : [];
          const isProps = /gradle\.properties$/i.test(path);
          // quoted literal in Gradle scripts; $/{} excluded so ${VAR} placeholders never match
          const gradleRe = /\b(?:store|key)Password\s*(?:=\s*|\s+)['"]([^'"${}]{4,})['"]/i;
          // bare literal value in gradle.properties only (in *.gradle a bare token is a variable reference)
          const propsRe = /^\s*[\w.]{0,40}(?:store|key)_?password\s*=\s*([^\s'"$#]{4,})\s*$/i;
          // "android" is the public, well-known debug keystore password; placeholders are not live secrets
          const benign = /^(android|changeme|changeit|password|123456|x{4,}|\*{4,}|\.{4,})$/i;
          for (let i = 0; i < lines.length && i < 8000; i++) {
            const line = lines[i];
            if (typeof line !== 'string' || line.length > 4096) continue;
            if (/^\s*(\/\/|\/\*|\*|#)/.test(line)) continue;
            let m = gradleRe.exec(line);
            if (!m && isProps) m = propsRe.exec(line);
            if (!m || benign.test(m[1])) continue;
            const masked = m[1].slice(0, 2) + '...';
            out.push({ line: i + 1, excerpt: line.trim().split(m[1]).join(masked).slice(0, 240) });
          }
        } catch (e) { /* never throw */ }
        return out;
      },
      remediation: 'Remove signing passwords from build scripts and gradle.properties in version control. Inject them via CI secret variables or a local, git-ignored properties file (storePassword System.getenv(...)), rotate the keystore password, and assess whether the signing key itself was ever committed.',
    },
    {
      kind: 'finding', id: 'MOB-020', category: 'mobile', severity: 'medium',
      title: 'Custom permission declared with protectionLevel "normal"', cwe: 'CWE-276',
      profiles: ['android'],
      compliance: [MASVS('MASVS-PLATFORM-1'), CRA_ACCESS],
      filePattern: MANIFEST, excludePattern: DEBUG_VARIANTS,
      multiline: true,
      pattern: /<permission\s[^>]{0,500}android:protectionLevel\s*=\s*"normal"/i,
      remediation: 'Use protectionLevel="signature" for permissions that guard your own components. A "normal" permission is granted automatically to any requesting app at install time, so it provides no real access control between apps.',
    },
    // =====================================================================
    // iOS - Info.plist / ATS, WebView, Keychain, storage, logging, transport
    // =====================================================================
    {
      kind: 'finding', id: 'MOB-021', category: 'mobile', severity: 'high',
      title: 'App Transport Security globally disabled (NSAllowsArbitraryLoads)', cwe: 'CWE-319',
      profiles: ['ios'],
      compliance: [MASVS('MASVS-NETWORK-1'), CRA_CONF],
      filePattern: /\.(plist|json)$/i,
      multiline: true,
      pattern: /<key>\s*NSAllowsArbitraryLoads\s*<\/key>\s*<true\s*\/>|"NSAllowsArbitraryLoads"\s*:\s*true/,
      remediation: 'Remove NSAllowsArbitraryLoads=true. It switches off ATS for every connection, permitting cleartext HTTP and weak TLS app-wide. If one legacy host needs an exception, scope it under NSExceptionDomains for that domain only and document the justification (required for App Store review).',
    },
    {
      kind: 'finding', id: 'MOB-022', category: 'mobile', severity: 'medium',
      title: 'ATS per-domain exception allows insecure HTTP loads', cwe: 'CWE-319',
      profiles: ['ios'],
      compliance: [MASVS('MASVS-NETWORK-1'), CRA_CONF],
      filePattern: /\.(plist|json)$/i,
      multiline: true,
      pattern: /<key>\s*NS(ThirdParty)?ExceptionAllowsInsecureHTTPLoads\s*<\/key>\s*<true\s*\/>|"NS(ThirdParty)?ExceptionAllowsInsecureHTTPLoads"\s*:\s*true/,
      remediation: 'Migrate the excepted domain to HTTPS and delete the NSExceptionAllowsInsecureHTTPLoads entry. Each exception is a standing MITM window for that host; track remaining exceptions with an expiry date and owner.',
    },
    {
      kind: 'finding', id: 'MOB-023', category: 'mobile', severity: 'medium',
      title: 'Deprecated UIWebView in use', cwe: 'CWE-1104',
      profiles: ['ios'],
      compliance: [MASVS('MASVS-PLATFORM-2'), 'CRA (EU) 2024/2847 Annex I Part II(2): address vulnerabilities (unmaintained component)'],
      filePattern: /\.(swift|m|mm|h|storyboard|xib)$/i,
      pattern: /\bUIWebView\b|<webView\s/,
      remediation: 'Replace UIWebView with WKWebView. UIWebView is deprecated, receives no security fixes, runs page content in-process (no sandbox between web content and the app), and apps using it are rejected from the App Store.',
    },
    {
      kind: 'finding', id: 'MOB-024', category: 'mobile', severity: 'medium',
      title: 'Keychain item stored with kSecAttrAccessibleAlways', cwe: 'CWE-922',
      profiles: ['ios'],
      compliance: [MASVS('MASVS-STORAGE-1'), GDPR32],
      filePattern: IOS_SRC,
      pattern: /\bkSecAttrAccessibleAlways(ThisDeviceOnly)?\b|accessibility\s*\(\s*\.always\b/,
      remediation: 'Use kSecAttrAccessibleWhenUnlockedThisDeviceOnly (or AfterFirstUnlockThisDeviceOnly for background access). "Always" items are decryptable even while the device is locked and, without ThisDeviceOnly, migrate into backups. They are the weakest Keychain protection class.',
    },
    {
      kind: 'finding', id: 'MOB-025', category: 'mobile', severity: 'medium',
      title: 'Credential stored in UserDefaults', cwe: 'CWE-922',
      profiles: ['ios'],
      compliance: [MASVS('MASVS-STORAGE-1'), GDPR32, CRA_CONF],
      filePattern: IOS_SRC, excludePattern: TEST_PATHS,
      pattern: /\b(UserDefaults|NSUserDefaults)\b[^\n;]{0,100}\bset(Object|Value)?\s*[(:][^\n]{0,100}forKey:\s*@?"[^"]{0,40}(passw(or)?d|pwd|token|secret|credential|api_?key|private_?key)s?(?![a-z])/i,
      remediation: 'Move secrets from UserDefaults to the Keychain (SecItemAdd or a wrapper like KeychainAccess) with a WhenUnlockedThisDeviceOnly accessibility class. UserDefaults is an unencrypted plist that is included in backups and trivially read from jailbroken or forensically imaged devices.',
    },
    {
      kind: 'finding', id: 'MOB-026', category: 'mobile', severity: 'medium',
      title: 'Sensitive value written to iOS log/console output', cwe: 'CWE-532',
      profiles: ['ios'],
      compliance: [MASVS('MASVS-STORAGE-2'), GDPR32],
      filePattern: /\.(swift|m|mm)$/i, excludePattern: TEST_PATHS,
      pattern: /\b(NSLog|print|debugPrint|os_log)\s*\([^)\n]{0,100}(?:\\\(\s*[\w.]{0,40}(passw(or)?d|pwd|token|secret|credential|api_?key)s?(?![a-z])|%@[^,)\n]{0,40},\s*[\w.]{0,40}(passw(or)?d|pwd|token|secret|credential|api_?key)s?(?![a-z])|\+\s*[\w.]{0,40}(passw(or)?d|pwd|token|secret|credential|api_?key)s?(?![a-z]))/i,
      remediation: 'Remove credential values from NSLog/print statements. The unified log is captured in sysdiagnoses and accessible via Console.app from a paired computer. Use os_log with the default %{private} redaction for any dynamic value, and strip debug prints from release builds.',
    },
    {
      kind: 'finding', id: 'MOB-027', category: 'mobile', severity: 'low',
      title: 'Cleartext http:// URL constructed for iOS networking', cwe: 'CWE-319',
      profiles: ['ios'],
      compliance: [MASVS('MASVS-NETWORK-1'), CRA_CONF],
      filePattern: IOS_SRC, excludePattern: TEST_PATHS,
      pattern: /\b(?:URL\s*\(\s*string:\s*"|URLWithString:\s*@")http:\/\/(?!localhost|127\.0\.0\.1|0\.0\.0\.0|192\.168\.|10\.|169\.254\.|(www\.)?example\.)/,
      remediation: 'Use https:// for all remote endpoints. ATS blocks most cleartext loads by default, so a literal http:// URL usually indicates either dead code or an ATS exception that should be removed along with it.',
    },
    {
      kind: 'finding', id: 'MOB-028', category: 'mobile', severity: 'high',
      title: 'TLS certificate validation disabled via allowsAnyHTTPSCertificate', cwe: 'CWE-295',
      profiles: ['ios'],
      compliance: [MASVS('MASVS-NETWORK-1'), CRA_CONF],
      filePattern: IOS_SRC, excludePattern: TEST_PATHS,
      pattern: /setAllowsAnyHTTPSCertificate\s*:\s*YES|allowsAnyHTTPSCertificate\s*=\s*(YES|true)/,
      remediation: 'Remove allowsAnyHTTPSCertificate. It is a private API that accepts any certificate, silently defeating TLS (and risking App Store rejection). Trust the system evaluation, and handle private CAs by anchoring SecTrustSetAnchorCertificates to that CA only.',
    },

    // =====================================================================
    // CRITERIA - scored mobile rubric (OWASP MASVS v2)
    // =====================================================================
    {
      kind: 'criterion', id: 'MOB-C01', category: 'mobile', weight: 3,
      label: 'Certificate pinning implemented for backend connections',
      reference: 'OWASP MASVS v2 MASVS-NETWORK-2 / CRA Annex I Part I(2)(e)',
      profiles: ['android', 'ios'],
      evaluate(ctx) {
        const h = ctx && ctx.helpers;
        if (!h) return { status: 'fail', evidence: 'Repository context unavailable.', recommendation: 'Implement certificate or SPKI pinning for first-party endpoints.' };
        // restrict to code/config files so prose ("TODO: add SSL pinning" in a README) cannot satisfy the criterion
        const hits = h.grep(/TrustKit|CertificatePinner|kTSKPublicKeyHashes|NSPinnedDomains|pinnedCertificates|AFSecurityPolicy|publicKeyHashes|sslPinning|ssl_pinning/i,
          { paths: /\.(java|kt|kts|swift|m|mm|h|xml|plist|json|gradle|podspec|ts|tsx|js)$/i, max: 3 });
        const nsc = h.anyContent(/<pin-set/i, /\.xml$/i);
        if (hits.length || nsc) {
          return { status: 'pass', evidence: 'Certificate pinning mechanism detected (' + (hits.length ? hits[0].path : 'network security config <pin-set>') + ').' };
        }
        return {
          status: 'fail',
          evidence: 'No pinning mechanism found (no TrustKit, OkHttp CertificatePinner, NSPinnedDomains, AFSecurityPolicy pinning, or network-security-config <pin-set>).',
          recommendation: 'Pin SPKI hashes of first-party backends: OkHttp CertificatePinner or <pin-set> in network_security_config on Android; NSPinnedDomains (iOS 14+) or TrustKit on iOS. Include a backup pin and a rotation procedure before enforcing.',
        };
      },
    },
    {
      kind: 'criterion', id: 'MOB-C02', category: 'mobile', weight: 2,
      label: 'Release builds use code shrinking/obfuscation (R8/ProGuard)',
      reference: 'OWASP MASVS v2 MASVS-RESILIENCE-3',
      profiles: ['android'],
      evaluate(ctx) {
        const h = ctx && ctx.helpers;
        if (!h) return { status: 'fail', evidence: 'Repository context unavailable.', recommendation: 'Enable R8 minification for release builds.' };
        const enabled = h.grep(/\bminifyEnabled\s*=?\s*true|\bisMinifyEnabled\s*=\s*true/, { paths: /build\.gradle(\.kts)?$/i, max: 1 });
        if (enabled.length) {
          return { status: 'pass', evidence: 'Code shrinking enabled in ' + enabled[0].path + ' (line ' + enabled[0].line + ').' };
        }
        const cfg = h.find(/proguard[\w.-]*\.(pro|cfg|txt)$/i);
        const refs = h.anyContent(/proguardFiles|dexguard/i, /build\.gradle(\.kts)?$/i);
        if (cfg.length || refs) {
          return {
            status: 'partial',
            evidence: 'ProGuard/R8 configuration present (' + (cfg[0] || 'referenced in Gradle') + ') but minifyEnabled true was not found in build scripts.',
            recommendation: 'Set isMinifyEnabled = true (and shrinkResources) for the release build type so R8 actually runs; keep mapping files for crash de-obfuscation.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No R8/ProGuard shrinking or obfuscation configuration detected.',
          recommendation: 'Enable R8 for release builds (isMinifyEnabled = true) with a maintained proguard-rules.pro. Unobfuscated APKs make credential-handling and licensing logic trivially reversible.',
        };
      },
    },
    {
      kind: 'criterion', id: 'MOB-C03', category: 'mobile', weight: 3,
      label: 'Platform secure storage used for credentials (Keystore / Keychain)',
      reference: 'OWASP MASVS v2 MASVS-STORAGE-1 / CRA Annex I Part I(2)(d) / GDPR Art. 32',
      profiles: ['android', 'ios'],
      evaluate(ctx) {
        const h = ctx && ctx.helpers;
        if (!h) return { status: 'fail', evidence: 'Repository context unavailable.', recommendation: 'Store credentials in the Android Keystore / iOS Keychain.' };
        // code + dependency manifests only - documentation mentioning these APIs must not count as usage
        const secure = h.grep(/EncryptedSharedPreferences|\bMasterKeys?\b|AndroidKeyStore|KeyGenParameterSpec|security-crypto|SecItemAdd|SecItemCopyMatching|kSecClassGenericPassword|KeychainAccess|KeychainSwift|KeychainWrapper/,
          { paths: /\.(java|kt|kts|swift|m|mm|h|gradle|toml|pbxproj)$|(^|\/)Podfile(\.lock)?$/i, max: 3 });
        const plaintext = (ctx.findings || []).filter(function (f) { return f && (f.ruleId === 'MOB-015' || f.ruleId === 'MOB-025'); });
        if (secure.length && !plaintext.length) {
          return { status: 'pass', evidence: 'Secure storage API usage detected (' + secure[0].path + '); no plaintext credential writes found.' };
        }
        if (secure.length) {
          return {
            status: 'partial',
            evidence: 'Secure storage APIs are used (' + secure[0].path + ') but plaintext credential writes were also flagged (' + plaintext.length + ' finding(s) under MOB-015/MOB-025).',
            recommendation: 'Migrate the remaining SharedPreferences/UserDefaults credential writes to EncryptedSharedPreferences / Keychain and wipe legacy plaintext entries on upgrade.',
          };
        }
        if (plaintext.length) {
          return {
            status: 'fail',
            evidence: 'Credentials are written to plaintext preferences (' + plaintext.length + ' finding(s)) and no Keystore/Keychain usage was detected.',
            recommendation: 'Adopt EncryptedSharedPreferences with a Keystore-backed MasterKey on Android and Keychain Services (kSecAttrAccessibleWhenUnlockedThisDeviceOnly) on iOS for all tokens and credentials.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No use of Android Keystore, EncryptedSharedPreferences, or iOS Keychain APIs detected.',
          recommendation: 'Use hardware-backed platform storage (Android Keystore / iOS Keychain) for session tokens, keys, and credentials instead of files, preferences, or databases.',
        };
      },
    },
    {
      kind: 'criterion', id: 'MOB-C04', category: 'mobile', weight: 3,
      label: 'Transport security not globally disabled (ATS / cleartext policy intact)',
      reference: 'OWASP MASVS v2 MASVS-NETWORK-1 / CRA Annex I Part I(2)(e)',
      profiles: ['android', 'ios'],
      evaluate(ctx) {
        const findings = (ctx && ctx.findings) || [];
        const globalOff = findings.filter(function (f) { return f && (f.ruleId === 'MOB-003' || f.ruleId === 'MOB-006' || f.ruleId === 'MOB-021'); });
        const scoped = findings.filter(function (f) { return f && (f.ruleId === 'MOB-007' || f.ruleId === 'MOB-022' || f.ruleId === 'MOB-029'); });
        if (globalOff.length) {
          const files = globalOff.map(function (f) { return f.file; }).filter(Boolean).slice(0, 3).join(', ');
          return {
            status: 'fail',
            evidence: 'Cleartext traffic / ATS is globally disabled (' + (files || globalOff.length + ' finding(s)') + ').',
            recommendation: 'Re-enable platform transport security: remove usesCleartextTraffic="true", cleartextTrafficPermitted="true", and NSAllowsArbitraryLoads. Scope any unavoidable legacy-host exception to a single domain.',
          };
        }
        if (scoped.length) {
          return {
            status: 'partial',
            evidence: 'Platform transport security is enabled globally, but ' + scoped.length + ' scoped exception(s) exist (user CA trust / per-domain insecure HTTP).',
            recommendation: 'Migrate excepted domains to HTTPS and remove user-CA trust from release configs; track each remaining exception with an owner and expiry.',
          };
        }
        return { status: 'pass', evidence: 'No findings indicate ATS/cleartext transport protections are disabled.' };
      },
    },
    {
      kind: 'criterion', id: 'MOB-C05', category: 'mobile', weight: 2,
      label: 'Backup/data-extraction rules exclude sensitive app data',
      reference: 'OWASP MASVS v2 MASVS-STORAGE-2 / GDPR Art. 32',
      profiles: ['android'],
      evaluate(ctx) {
        const h = ctx && ctx.helpers;
        if (!h) return { status: 'fail', evidence: 'Repository context unavailable.', recommendation: 'Define android:dataExtractionRules excluding credentials.' };
        const manifests = h.find(/(^|\/)AndroidManifest\.xml$/i);
        if (!manifests.length) return { status: 'na', evidence: 'No AndroidManifest.xml found in the repository tree.' };
        let combined = '';
        for (let i = 0; i < manifests.length && i < 5; i++) {
          const c = h.read(manifests[i]);
          if (c) combined += c + '\n';
        }
        if (/android:(dataExtractionRules|fullBackupContent)\s*=\s*"@xml\//i.test(combined)) {
          return { status: 'pass', evidence: 'Manifest references backup exclusion rules (dataExtractionRules / fullBackupContent).' };
        }
        if (/android:allowBackup\s*=\s*"false"/i.test(combined)) {
          return { status: 'pass', evidence: 'Auto backup is disabled entirely (android:allowBackup="false").' };
        }
        const ruleFiles = h.find(/(^|\/)res\/xml\/(backup_rules|full_backup_content|data_extraction_rules)[\w-]*\.xml$/i);
        if (ruleFiles.length) {
          return {
            status: 'partial',
            evidence: 'Backup rules file exists (' + ruleFiles[0] + ') but no manifest reference to it was confirmed.',
            recommendation: 'Wire the rules file into the manifest via android:dataExtractionRules (API 31+) and android:fullBackupContent so the exclusions actually apply.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No backup exclusion rules (dataExtractionRules / fullBackupContent) and backup is not disabled.',
          recommendation: 'Add android:dataExtractionRules (and android:fullBackupContent for API < 31) excluding auth tokens, key material, and user databases from cloud backup and device-to-device transfer, or set android:allowBackup="false".',
        };
      },
    },
    {
      kind: 'criterion', id: 'MOB-C06', category: 'mobile', weight: 1,
      label: 'Deep links use verified App Links / Universal Links',
      reference: 'OWASP MASVS v2 MASVS-PLATFORM-1',
      profiles: ['android', 'ios'],
      evaluate(ctx) {
        const h = ctx && ctx.helpers;
        if (!h) return { status: 'na', evidence: 'Repository context unavailable.' };
        const androidScheme = h.anyContent(/android:scheme\s*=\s*"/i, /AndroidManifest\.xml$/i);
        const iosScheme = h.anyContent(/CFBundleURLSchemes/, /\.(plist|json)$/i);
        const androidVerified = h.anyContent(/android:autoVerify\s*=\s*"true"/i, /AndroidManifest\.xml$/i) || h.find(/(^|\/)assetlinks\.json$/i).length > 0;
        const iosVerified = h.anyContent(/applinks:/, /\.(entitlements|plist)$/i) || h.find(/apple-app-site-association/i).length > 0;
        const links = androidScheme || iosScheme;
        const verified = androidVerified || iosVerified;
        if (!links && !verified) return { status: 'na', evidence: 'No deep link or custom URL scheme declarations detected.' };
        if (verified) {
          return { status: 'pass', evidence: 'Verified link association detected (' + (androidVerified ? 'android:autoVerify/assetlinks.json' : 'associated domains/apple-app-site-association') + ').' };
        }
        return {
          status: 'fail',
          evidence: 'Custom URL schemes are declared but no verified App Links (autoVerify + assetlinks.json) or Universal Links (applinks + AASA) found.',
          recommendation: 'Custom schemes can be claimed by any installed app and used to hijack links or steal OAuth codes. Adopt verified Android App Links and iOS Universal Links for sensitive flows, and validate all parameters received via deep links.',
        };
      },
    },
  ];
})(globalThis);
