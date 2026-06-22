/* Berkner Tech Security Scanner - cryptography & FIPS 140-3 alignment rule pack */
(function (g) {
  'use strict';
  const BT = (g.BTScan = g.BTScan || {});
  BT.rules = BT.rules || {};

  const FIPS_ALGO = 'FIPS 140-3 / NIST SP 800-131A Rev. 2: algorithm not approved';
  const CRA_CONF = 'CRA (EU) 2024/2847 Annex I Part I(2)(e): confidentiality protection';
  const TLS_REF = 'NIST SP 800-52 Rev. 2: TLS guidance';
  const CODE_EXT = /\.(c|h|cpp|hpp|cc|ino|py|js|mjs|ts|jsx|tsx|go|rs|java|kt|swift|m|mm|rb|php|cs|scala|sh|ps1)$/i;
  const TEST_PATH = /(^|\/)(test|tests|spec|specs|__tests__|fixtures?|examples?|samples?|docs?|benchmark)\//i;

  BT.rules.cryptoFips = [
    // ---- Broken / legacy algorithms ----
    {
      kind: 'finding', id: 'CRY-001', category: 'crypto', severity: 'medium',
      title: 'MD5 used (not approved for any security purpose)', cwe: 'CWE-328',
      compliance: [FIPS_ALGO, CRA_CONF],
      filePattern: CODE_EXT, excludePattern: TEST_PATH,
      pattern: /\b(hashlib\.md5|createHash\(\s*['"]md5['"]|MessageDigest\.getInstance\(\s*['"]MD5['"]|EVP_md5|MD5CryptoServiceProvider|crypto\/md5|MD5\.Create|Digest::MD5|md5_init|mbedtls_md5|CC_MD5)\b/,
      remediation: 'Replace MD5 with SHA-256 or SHA-3. If used for checksums only, document that it is not a security control. Better still, use SHA-256 anyway.',
    },
    {
      kind: 'finding', id: 'CRY-002', category: 'crypto', severity: 'medium',
      title: 'SHA-1 used in a security context', cwe: 'CWE-328',
      compliance: [FIPS_ALGO + ' (SHA-1 disallowed for signatures after 2030; collisions practical)', CRA_CONF],
      filePattern: CODE_EXT, excludePattern: TEST_PATH,
      pattern: /\b(hashlib\.sha1|createHash\(\s*['"]sha1['"]|MessageDigest\.getInstance\(\s*['"]SHA-?1['"]|EVP_sha1|SHA1CryptoServiceProvider|crypto\/sha1|SHA1\.Create|mbedtls_sha1|CC_SHA1)\b/,
      remediation: 'Migrate to SHA-256/SHA-384. SHA-1 collisions are practical (SHAttered); it is disallowed for digital signatures.',
    },
    {
      kind: 'finding', id: 'CRY-003', category: 'crypto', severity: 'high',
      title: 'DES / 3DES cipher in use', cwe: 'CWE-327',
      compliance: [FIPS_ALGO + ' (TDEA disallowed after 2023)', CRA_CONF],
      filePattern: CODE_EXT, excludePattern: TEST_PATH,
      pattern: /\b(Cipher\.getInstance\(\s*['"](DES|DESede)|DES\.new|TripleDES|DES3|EVP_des|mbedtls_des|CipherMode\.DES|crypto\/des)\b/,
      remediation: 'Replace DES/3DES with AES-128/256 (GCM mode preferred). 3DES is formally disallowed by NIST since the end of 2023.',
    },
    {
      kind: 'finding', id: 'CRY-004', category: 'crypto', severity: 'high',
      title: 'RC4 stream cipher in use', cwe: 'CWE-327',
      compliance: [FIPS_ALGO, 'RFC 7465: RC4 prohibited in TLS'],
      filePattern: CODE_EXT, excludePattern: TEST_PATH,
      pattern: /\b(ARC4|RC4\.new|EVP_rc4|Cipher\.getInstance\(\s*['"]RC4|allowRC4|mbedtls_arc4)\b/,
      remediation: 'Remove RC4 entirely. It is broken and prohibited in TLS (RFC 7465). Use AES-GCM or ChaCha20-Poly1305.',
    },
    {
      kind: 'finding', id: 'CRY-005', category: 'crypto', severity: 'medium',
      title: 'AES in ECB mode (pattern-leaking)', cwe: 'CWE-327',
      compliance: ['NIST SP 800-38A: ECB does not provide semantic security', CRA_CONF],
      filePattern: CODE_EXT, excludePattern: TEST_PATH,
      pattern: /\b(AES\/ECB|MODE_ECB|EVP_aes_(128|192|256)_ecb|CipherMode\.ECB|aes-(128|192|256)-ecb|mbedtls_aes_crypt_ecb)\b/i,
      remediation: 'Switch to an authenticated mode: AES-GCM (or AES-CBC with HMAC if GCM is unavailable). ECB leaks plaintext structure.',
    },
    {
      kind: 'finding', id: 'CRY-006', category: 'crypto', severity: 'high',
      title: 'Weak RSA/DH key size (< 2048 bits)', cwe: 'CWE-326',
      compliance: ['NIST SP 800-57 Part 1: minimum 2048-bit RSA/DH', FIPS_ALGO],
      filePattern: CODE_EXT, excludePattern: TEST_PATH,
      pattern: /\b(RSA_generate_key\(\s*(512|768|1024)\b|generate(_private)?_key\([^)]*(512|768|1024)\)|keysize\s*[:=]\s*(512|768|1024)\b|key_size\s*[:=]\s*(512|768|1024)\b|KeyPairGenerator[\s\S]{0,40}initialize\(\s*(512|768|1024)\)|rsa\.GenerateKey\([^,]*,\s*(512|768|1024)\)|modulus_length\s*[:=]\s*(512|768|1024)\b)/,
      remediation: 'Generate RSA/DH keys of at least 2048 bits (3072 recommended for new systems), or migrate to ECDSA P-256 / Ed25519.',
    },
    // ---- Insecure randomness ----
    {
      kind: 'finding', id: 'CRY-007', category: 'crypto', severity: 'high',
      title: 'Non-cryptographic RNG used for security material', cwe: 'CWE-338',
      compliance: ['FIPS 140-3: approved DRBG required (SP 800-90A)', CRA_CONF],
      filePattern: CODE_EXT, excludePattern: TEST_PATH,
      check(file, ctx) {
        const out = [];
        const secCtx = /(token|secret|password|passwd|nonce|session|api[_-]?key|salt|iv\b|otp|csrf|auth)/i;
        const weakRng = /(Math\.random\s*\(|random\.(random|randint|choice|randrange)\s*\(|\bnew Random\(\)|\brand\s*\(\s*\)|java\.util\.Random)/;
        for (let i = 0; i < file.lines.length; i++) {
          const line = file.lines[i];
          if (line.length > 500) continue;
          if (weakRng.test(line) && secCtx.test(line)) {
            out.push({ line: i + 1, excerpt: line });
          }
        }
        return out;
      },
      remediation: 'Use a CSPRNG: crypto.getRandomValues / crypto.randomBytes (JS), secrets module (Python), SecureRandom (Java), getrandom()/HW TRNG (C/embedded).',
    },
    {
      kind: 'finding', id: 'CRY-008', category: 'crypto', severity: 'medium',
      title: 'rand() seeded with time (predictable key material risk)', cwe: 'CWE-337',
      compliance: ['NIST SP 800-90A: approved DRBG seeding'],
      filePattern: /\.(c|h|cpp|hpp|cc|ino)$/i, excludePattern: TEST_PATH,
      pattern: /srand\s*\(\s*(time\s*\(|\(unsigned\)?\s*time)/,
      remediation: 'Never seed security-relevant randomness with wall-clock time. Use the platform CSPRNG or hardware TRNG (e.g. esp_random, STM32 RNG peripheral).',
    },
    // ---- TLS misconfiguration ----
    {
      kind: 'finding', id: 'CRY-009', category: 'crypto', severity: 'high',
      title: 'Legacy TLS/SSL protocol version enabled', cwe: 'CWE-326',
      compliance: [TLS_REF + ' (TLS 1.2 minimum)', CRA_CONF],
      filePattern: CODE_EXT, excludePattern: TEST_PATH,
      pattern: /\b(PROTOCOL_SSLv2|PROTOCOL_SSLv3|PROTOCOL_TLSv1\b|PROTOCOL_TLSv1_1|SSLv3_method|TLSv1_method|TLSv1_1_method|SSLContext\.getInstance\(\s*['"](SSL|SSLv3|TLSv1|TLSv1\.1)['"]|MBEDTLS_SSL_PROTO_TLS1\b|MBEDTLS_SSL_PROTO_TLS1_1|SslProtocols\.(Ssl2|Ssl3|Tls\b|Tls11)|tls1\.0|TLS1_VERSION)\b/,
      remediation: 'Configure TLS 1.2 as the minimum protocol version (TLS 1.3 preferred). Disable SSLv2/v3 and TLS 1.0/1.1 explicitly.',
    },
    {
      kind: 'finding', id: 'CRY-010', category: 'crypto', severity: 'high',
      title: 'TLS certificate validation disabled', cwe: 'CWE-295',
      compliance: [TLS_REF, CRA_CONF, 'ETSI EN 303 645 5.5-1: secure communication'],
      filePattern: CODE_EXT,
      pattern: /(verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|CURLOPT_SSL_VERIFYPEER\s*,\s*(0|false)|ssl\._create_unverified_context|--insecure\b|\bcurl\s+(-[a-zA-Z]*k)\b|VERIFY_NONE|setVerify\(SSL_VERIFY_NONE|check_hostname\s*=\s*False)/,
      remediation: 'Re-enable certificate validation everywhere. For internal CAs, distribute the CA certificate instead of disabling verification; for embedded targets pin the server certificate or CA.',
    },
    {
      kind: 'finding', id: 'CRY-011', category: 'crypto', severity: 'high',
      title: 'mbedTLS configured to skip server authentication', cwe: 'CWE-295',
      profiles: ['embedded', 'hardware'],
      compliance: ['ETSI EN 303 645 5.5-1', 'RED 2014/53/EU Art. 3.3(d) via EN 18031-1 [SCM]'],
      pattern: /mbedtls_ssl_conf_authmode\s*\([^,]+,\s*MBEDTLS_SSL_VERIFY_(NONE|OPTIONAL)\s*\)/,
      remediation: 'Use MBEDTLS_SSL_VERIFY_REQUIRED and provision a CA certificate (or pinned server cert) on the device.',
    },
    // ---- Password storage / KDF ----
    {
      kind: 'finding', id: 'CRY-012', category: 'crypto', severity: 'high',
      title: 'Plain hash used for password storage', cwe: 'CWE-916',
      compliance: ['NIST SP 800-63B section 5.1.1.2: memory-hard or iterated KDF required'],
      filePattern: CODE_EXT, excludePattern: TEST_PATH,
      pattern: /(password|passwd|pwd)[^\n]{0,40}(hashlib\.(md5|sha1|sha256|sha512)|createHash\(\s*['"](md5|sha1|sha256)|MessageDigest|md5\s*\(|sha1\s*\()/i,
      remediation: 'Hash passwords with Argon2id, scrypt, bcrypt, or PBKDF2-HMAC (at least 600,000 iterations for SHA-256 per OWASP). Plain digests are crackable at billions of guesses/second.',
    },
    {
      kind: 'finding', id: 'CRY-013', category: 'crypto', severity: 'medium',
      title: 'PBKDF2 iteration count below modern guidance', cwe: 'CWE-916',
      compliance: ['OWASP Password Storage Cheat Sheet / NIST SP 800-132'],
      filePattern: CODE_EXT, excludePattern: TEST_PATH,
      check(file) {
        const out = [];
        const re = /pbkdf2[^\n(]*\([^)]*?(\b\d{2,6}\b)/i;
        for (let i = 0; i < file.lines.length; i++) {
          const line = file.lines[i];
          if (line.length > 500 || !/pbkdf2/i.test(line)) continue;
          const m = re.exec(line);
          if (m) {
            const iters = parseInt(m[1], 10);
            if (iters > 0 && iters < 100000) out.push({ line: i + 1, excerpt: line, message: 'PBKDF2 with only ' + iters + ' iterations' });
          }
        }
        return out;
      },
      remediation: 'Raise PBKDF2 iterations to at least 600,000 (SHA-256) per current OWASP guidance, or switch to Argon2id.',
    },
    {
      kind: 'finding', id: 'CRY-014', category: 'crypto', severity: 'medium',
      title: 'bcrypt cost factor below 10', cwe: 'CWE-916',
      compliance: ['OWASP Password Storage Cheat Sheet'],
      filePattern: CODE_EXT, excludePattern: TEST_PATH,
      pattern: /(gensalt\(\s*[0-9]\s*\)|bcrypt[^\n]{0,30}(rounds|cost|logRounds)\s*[:=]\s*[0-9]\b|BCrypt\.with[^\n]{0,30}\(\s*[0-9]\s*[,)])/,
      remediation: 'Use a bcrypt cost factor of at least 10 (12 recommended where latency budget allows).',
    },
    // ---- Hardcoded crypto parameters ----
    {
      kind: 'finding', id: 'CRY-015', category: 'crypto', severity: 'high',
      title: 'Hardcoded IV / static salt', cwe: 'CWE-329',
      compliance: ['NIST SP 800-38D: unique IVs required', CRA_CONF],
      filePattern: CODE_EXT, excludePattern: TEST_PATH,
      pattern: /(\b(iv|nonce)\s*=\s*b?["'][A-Za-z0-9+/=\\x]{8,}["']|new IvParameterSpec\s*\(\s*["'][^"']+["']|\bsalt\s*=\s*b?["'][A-Za-z0-9]{4,}["'])/,
      remediation: 'Generate a fresh random IV/nonce per encryption operation and a unique random salt per credential; store them alongside the ciphertext.',
    },
    {
      kind: 'finding', id: 'CRY-016', category: 'crypto', severity: 'high',
      title: 'Hardcoded symmetric key byte array in source', cwe: 'CWE-321',
      profiles: ['embedded', 'hardware'],
      compliance: ['FIPS 140-3 / SP 800-57: key management', 'ETSI EN 303 645 5.4-2: secure storage of security parameters'],
      pattern: /(uint8_t|unsigned char|const char|byte)\s+\w*(aes|key|hmac|secret)\w*\s*\[\s*\d*\s*\]\s*=\s*\{\s*0x[0-9A-Fa-f]{2}\s*,/i,
      redact: true,
      remediation: 'Move keys out of firmware images: derive per-device keys at provisioning, store them in a secure element (ATECC608/SE050) or encrypted NVS, and never commit key material.',
    },
    {
      kind: 'finding', id: 'CRY-017', category: 'crypto', severity: 'medium',
      title: 'JWT signed with short literal secret', cwe: 'CWE-321',
      compliance: ['RFC 8725: JWT Best Practices'],
      filePattern: CODE_EXT, excludePattern: TEST_PATH,
      pattern: /jwt\.(sign|encode)\s*\([^)]{0,120},\s*["'][^"']{1,15}["']/,
      redact: true,
      remediation: 'Use a random secret of at least 256 bits from configuration (or asymmetric RS256/ES256 keys). Rotate the current secret, because short secrets are brute-forceable offline.',
    },
    {
      kind: 'finding', id: 'CRY-018', category: 'crypto', severity: 'high',
      title: 'JWT "none" algorithm accepted', cwe: 'CWE-347',
      compliance: ['RFC 8725 section 3.1: alg:none must be rejected'],
      filePattern: CODE_EXT,
      pattern: /(algorithms?\s*[:=]\s*\[?\s*["']none["']|alg\s*[:=]\s*["']none["'])/i,
      remediation: 'Reject the "none" algorithm explicitly and pin the expected algorithm when verifying JWTs.',
    },
    {
      kind: 'finding', id: 'CRY-019', category: 'crypto', severity: 'low',
      title: 'XOR-based "encryption" loop', cwe: 'CWE-327',
      profiles: ['embedded', 'hardware'],
      compliance: [FIPS_ALGO],
      pattern: /\w+\s*\[\s*\w+\s*\]\s*(\^=|=\s*\w+\s*\[\s*\w+\s*\]\s*\^)\s*(key|secret|pass)/i,
      remediation: 'XOR with a repeating key is obfuscation, not encryption. Use AES-GCM via the platform crypto library (mbedTLS, wolfSSL, PSA Crypto).',
    },
    // ---- Criteria ----
    {
      kind: 'criterion', id: 'CRY-C01', category: 'crypto', weight: 4,
      label: 'No non-approved cryptographic algorithms detected',
      reference: 'FIPS 140-3 / NIST SP 800-131A Rev. 2',
      evaluate(ctx) {
        const algoIds = ['CRY-001', 'CRY-002', 'CRY-003', 'CRY-004', 'CRY-005', 'CRY-019'];
        const hits = (ctx.findings || []).filter(f => algoIds.includes(f.ruleId));
        if (!hits.length) return { status: 'pass', evidence: 'No MD5/SHA-1/DES/RC4/ECB usage detected in scanned files.' };
        return { status: 'fail', evidence: hits.length + ' legacy-algorithm finding(s): ' + Array.from(new Set(hits.map(h => h.ruleId))).join(', '),
          recommendation: 'Replace legacy algorithms with FIPS-approved ones (AES-GCM, SHA-256/3, ECDSA/RSA-2048+).' };
      },
    },
    {
      kind: 'criterion', id: 'CRY-C02', category: 'crypto', weight: 5,
      label: 'TLS certificate validation is never disabled',
      reference: 'NIST SP 800-52 Rev. 2 / CWE-295',
      evaluate(ctx) {
        const hits = (ctx.findings || []).filter(f => f.ruleId === 'CRY-010' || f.ruleId === 'CRY-011');
        if (!hits.length) return { status: 'pass', evidence: 'No disabled-verification patterns found.' };
        return { status: 'fail', evidence: hits.length + ' location(s) disable certificate validation.',
          recommendation: 'Re-enable verification and distribute/pin CA certificates instead.' };
      },
    },
    {
      kind: 'criterion', id: 'CRY-C03', category: 'crypto', weight: 3,
      label: 'Modern password-storage KDF in use',
      reference: 'NIST SP 800-63B section 5.1.1.2',
      evaluate(ctx) {
        const hasAuth = ctx.helpers.anyContent(/(login|signin|authenticate|register|create_user|password)/i);
        if (!hasAuth) return { status: 'na', evidence: 'No authentication code detected.' };
        const good = ctx.helpers.anyContent(/\b(argon2|scrypt|bcrypt|pbkdf2)/i);
        const bad = (ctx.findings || []).some(f => f.ruleId === 'CRY-012');
        if (bad) return { status: 'fail', evidence: 'Plain digests appear to be used on passwords.', recommendation: 'Adopt Argon2id or bcrypt for credential storage.' };
        if (good) return { status: 'pass', evidence: 'Memory-hard / iterated KDF library usage detected.' };
        return { status: 'partial', evidence: 'Authentication code present but no recognizable password-hashing KDF found.', recommendation: 'Verify credentials are hashed with Argon2id/bcrypt/PBKDF2, not stored in plaintext or plain digests.' };
      },
    },
    {
      kind: 'criterion', id: 'CRY-C04', category: 'crypto', weight: 3,
      label: 'TLS 1.2+ enforced where TLS is configured',
      reference: 'NIST SP 800-52 Rev. 2',
      evaluate(ctx) {
        const usesTls = ctx.helpers.anyContent(/\b(tls|ssl|https)/i);
        if (!usesTls) return { status: 'na', evidence: 'No TLS usage detected.' };
        const legacy = (ctx.findings || []).some(f => f.ruleId === 'CRY-009');
        if (legacy) return { status: 'fail', evidence: 'Legacy SSL/TLS protocol versions are enabled.', recommendation: 'Set the minimum protocol version to TLS 1.2 and remove legacy protocol constants.' };
        return { status: 'pass', evidence: 'No legacy protocol versions detected in TLS configuration.' };
      },
    },
    {
      kind: 'criterion', id: 'CRY-C05', category: 'crypto', weight: 1,
      label: 'FIPS-validated module usage declared',
      reference: 'FIPS 140-3 (module validation, CMVP)',
      evaluate(ctx) {
        const fips = ctx.helpers.anyContent(/\b(fips[ _-]?(mode|provider|140)|openssl.*fips|fips=1|FIPS_mode_set)\b/i);
        if (fips) return { status: 'pass', evidence: 'FIPS module/mode references found.' };
        return { status: 'fail', evidence: 'No FIPS-validated module usage declared.',
          recommendation: 'If FIPS 140-3 compliance is required (US federal / regulated buyers), build against a CMVP-validated module (e.g. OpenSSL 3 FIPS provider) and document the validation certificate number.' };
      },
    },
    {
      kind: 'criterion', id: 'CRY-C06', category: 'crypto', weight: 2,
      label: 'Key management practices documented',
      reference: 'NIST SP 800-57 Part 1',
      evaluate(ctx) {
        const docs = ctx.helpers.grep(/\b(key (rotation|management|storage)|rotate[sd]? (the )?keys?|kms|hsm|secrets? manager|vault)\b/i, { paths: /\.(md|rst|txt|adoc)$/i, max: 5 });
        if (docs.length) return { status: 'pass', evidence: 'Key-management practices referenced in ' + docs[0].path + '.' };
        const usesCrypto = ctx.helpers.anyContent(/\b(encrypt|aes|rsa|hmac|sign)/i);
        if (!usesCrypto) return { status: 'na', evidence: 'No cryptographic operations detected.' };
        return { status: 'fail', evidence: 'Cryptography is used but key management is undocumented.',
          recommendation: 'Document key generation, storage, rotation, and revocation (SP 800-57). State where keys live (HSM, KMS, secure element) and who can access them.' };
      },
    },
  ];
})(globalThis);
