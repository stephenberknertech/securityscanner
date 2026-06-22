/* Berkner Tech Security Scanner - hardware & embedded/firmware security rule pack */
(function (g) {
  'use strict';
  const BT = (g.BTScan = g.BTScan || {});
  BT.rules = BT.rules || {};

  const EMB = ['embedded', 'hardware'];
  const ETSI = p => 'ETSI EN 303 645 ' + p;
  const EN18031 = m => 'RED 2014/53/EU Art. 3.3(d) via EN 18031-1:2024 [' + m + ']';
  const CRA = p => 'CRA (EU) 2024/2847 Annex I Part I' + p;
  const FW_EXT = /\.(c|h|cpp|hpp|cc|ino|pde|py|rs|conf|ini|cfg|txt|cmake)$/i;
  const SCH_EXT = /\.(kicad_sch|kicad_pcb|sch|net)$/i;

  BT.rules.embeddedHardware = [
    // ---- Network services on device ----
    {
      kind: 'finding', id: 'EMB-001', category: 'embedded', severity: 'high',
      title: 'Telnet service on device', cwe: 'CWE-319', profiles: EMB,
      compliance: [ETSI('5.6-1: minimize attack surface'), CRA('(2)(j): attack surface limitation')],
      pattern: /\b(TelnetServer|telnetd|telnet_server|ESPTelnet|listen\s*\(\s*23\s*[,)]|server\s*\(\s*23\s*\))\b/,
      remediation: 'Remove telnet. It transmits credentials in cleartext. Use SSH with key auth, or an authenticated TLS console; disable the service entirely in production builds.',
    },
    {
      kind: 'finding', id: 'EMB-002', category: 'embedded', severity: 'high',
      title: 'Firmware/OTA update fetched over plain HTTP', cwe: 'CWE-494', profiles: EMB,
      compliance: [ETSI('5.3-10: verify update authenticity'), EN18031('SUM'), CRA('(2)(c)/(f)')],
      pattern: /(HTTPUpdate|httpUpdate|ESPhttpUpdate|esp_http_client|ota|update)[^\n]{0,80}["']http:\/\//i,
      remediation: 'Serve updates over HTTPS with certificate validation AND verify a cryptographic signature on the image before flashing (e.g. ESP-IDF secure OTA, MCUboot signed images).',
    },
    {
      kind: 'finding', id: 'EMB-003', category: 'embedded', severity: 'medium',
      title: 'MQTT broker connection without TLS', cwe: 'CWE-319', profiles: EMB,
      compliance: [ETSI('5.5-1: communicate securely'), EN18031('SCM')],
      pattern: /(["']mqtt:\/\/|setServer\s*\([^)]+,\s*1883\s*\)|mqtt[^\n]{0,40}port\s*[:=]\s*1883)/i,
      remediation: 'Use MQTT over TLS (mqtts://, port 8883) with broker certificate validation; add per-device credentials or mutual TLS.',
    },
    {
      kind: 'finding', id: 'EMB-004', category: 'embedded', severity: 'medium',
      title: 'Plain FTP service or client on device', cwe: 'CWE-319', profiles: EMB,
      compliance: [ETSI('5.6-1')],
      pattern: /\b(FtpServer|ftpd|FTPClient|ftp_server|listen\s*\(\s*21\s*[,)])\b/,
      remediation: 'Replace FTP with SFTP/HTTPS. Cleartext file transfer exposes firmware and credentials on the local network.',
    },
    // ---- Credentials & provisioning ----
    {
      kind: 'finding', id: 'EMB-005', category: 'embedded', severity: 'high',
      title: 'Default credential pair in firmware/config', cwe: 'CWE-1392', profiles: EMB,
      compliance: [ETSI('5.1-1: no universal default passwords'), EN18031('AUM'), CRA('(2)(b): secure by default')],
      pattern: /(["'](admin|root|user)["']\s*,\s*["'](admin|root|password|1234|12345|123456|default|guest)["']|default_pass(word)?\s*[:=]\s*["'][^"']+["']|DEFAULT_PASSWORD\s*[:=]\s*["'][^"']+["'])/i,
      redact: true,
      remediation: 'Eliminate universal default credentials: force per-device unique passwords (printed on label / set at provisioning) or first-boot credential setup. This is the #1 botnet entry vector and explicitly banned by EN 303 645 and EN 18031.',
    },
    {
      kind: 'finding', id: 'EMB-006', category: 'embedded', severity: 'medium',
      title: 'Secrets logged to serial/debug console', cwe: 'CWE-532', profiles: EMB,
      compliance: [ETSI('5.4-1: secure storage'), CRA('(2)(d)')],
      filePattern: FW_EXT,
      pattern: /(Serial\.print(ln)?|printf|ESP_LOGI?|LOG_INF|NRF_LOG_INFO)\s*\([^)]*\b(password|passwd|api_?key|secret|token|private_?key)\b/i,
      remediation: 'Strip credential logging from production firmware. UART output is readable by anyone with physical access. Gate verbose logs behind a debug build flag.',
    },
    {
      kind: 'finding', id: 'EMB-007', category: 'embedded', severity: 'medium',
      title: 'Plaintext credential written to EEPROM/NVS/flash', cwe: 'CWE-312', profiles: EMB,
      compliance: [ETSI('5.4-1'), EN18031('SSM')],
      pattern: /(EEPROM\.(put|write|writeString)|nvs_set_(str|blob)|preferences\.put(String|Bytes)|LittleFS|SPIFFS)[^\n]{0,60}\b(password|passwd|secret|api_?key|token)\b/i,
      remediation: 'Encrypt credentials at rest: ESP-IDF NVS encryption, encrypted filesystem, or store only salted hashes / tokens that can be rotated.',
    },
    {
      kind: 'finding', id: 'EMB-008', category: 'embedded', severity: 'medium',
      title: 'WPS enabled', cwe: 'CWE-287', profiles: EMB,
      compliance: [EN18031('ACM')],
      pattern: /\b(WiFi\.beginWPS|wps_start|esp_wifi_wps_enable|CONFIG_WPS)\b/,
      remediation: 'Disable WPS. PIN-based WPS is brute-forceable in hours. Use modern provisioning (BLE/SoftAP with per-device secret, DPP).',
    },
    {
      kind: 'finding', id: 'EMB-009', category: 'embedded', severity: 'high',
      title: 'LoRaWAN ABP session keys hardcoded', cwe: 'CWE-321', profiles: EMB,
      compliance: [EN18031('SSM'), 'LoRa Alliance security recommendations: prefer OTAA'],
      pattern: /\b(NWKSKEY|APPSKEY|nwkSKey|appSKey)\s*(\[\])?\s*=\s*\{?\s*0x[0-9A-Fa-f]{2}/,
      redact: true,
      remediation: 'Use OTAA join with per-device root keys provisioned securely instead of ABP with static session keys committed to source.',
    },
    // ---- BLE ----
    {
      kind: 'finding', id: 'EMB-010', category: 'embedded', severity: 'medium',
      title: 'BLE pairing configured without authentication (Just Works)', cwe: 'CWE-287', profiles: EMB,
      compliance: ['RED 2014/53/EU Art. 3.3(e) via EN 18031-2', ETSI('5.5-1')],
      pattern: /\b(ESP_LE_AUTH_NO_BOND|ESP_LE_AUTH_BOND\b(?!.*MITM)|BLESecurity\s*\(\s*\)|setAuthenticationMode\(\s*ESP_LE_AUTH_NO_BOND|NoInputNoOutput|BT_SECURITY_L1|pairing_mode\s*=\s*JUST_WORKS)/,
      remediation: 'Require authenticated pairing (numeric comparison or passkey) for any characteristic that changes device state or carries personal data; use LE Secure Connections with MITM protection.',
    },
    {
      kind: 'finding', id: 'EMB-011', category: 'embedded', severity: 'medium',
      title: 'BLE characteristic writable without encryption', cwe: 'CWE-306', profiles: EMB,
      compliance: [EN18031('ACM'), 'RED 2014/53/EU Art. 3.3(e) via EN 18031-2'],
      pattern: /PROPERTY_WRITE(?![A-Z_])(?![^\n]*PERMISSION_WRITE_ENC)/,
      remediation: 'Set encrypted/authenticated write permissions (e.g. ESP_GATT_PERM_WRITE_ENC_MITM) on writable characteristics.',
    },
    // ---- Boot, debug, hardening config ----
    {
      kind: 'finding', id: 'EMB-012', category: 'embedded', severity: 'medium',
      title: 'Secure boot / flash encryption explicitly disabled in committed config', cwe: 'CWE-1326', profiles: EMB,
      compliance: [CRA('(2)(f): integrity'), EN18031('SUM')],
      filePattern: /(^|\/)(sdkconfig[^/]*|prj\.conf|.*defconfig)$/i,
      pattern: /^#?\s*(CONFIG_SECURE_BOOT|CONFIG_FLASH_ENCRYPTION_ENABLED|CONFIG_SECURE_FLASH_ENC_ENABLED|CONFIG_BOOT_SIGNATURE)( is not set|\s*=\s*n\b)/,
      remediation: 'Enable secure boot and flash encryption for production builds; keep development overrides out of the committed default config.',
    },
    {
      kind: 'finding', id: 'EMB-013', category: 'embedded', severity: 'medium',
      title: 'Stack smashing protection disabled', cwe: 'CWE-1326', profiles: EMB,
      compliance: [CRA('(2)(k): exploitation mitigation')],
      pattern: /(CONFIG_COMPILER_STACK_CHECK_MODE_NONE\s*=\s*y|-fno-stack-protector)/,
      remediation: 'Enable stack canaries (CONFIG_COMPILER_STACK_CHECK_MODE_STRONG / -fstack-protector-strong). This is cheap insurance against memory-corruption exploitation.',
    },
    {
      kind: 'finding', id: 'EMB-014', category: 'embedded', severity: 'low',
      title: 'Watchdog disabled', cwe: 'CWE-1329', profiles: EMB,
      compliance: [CRA('(2)(h): resilience')],
      pattern: /(CONFIG_ESP_TASK_WDT(_EN)?\s*(=\s*n| is not set)|disableCore[01]WDT|wdt_disable|IWDG_OFF)/i,
      remediation: 'Keep the hardware watchdog enabled so a wedged device recovers instead of staying in an undefined (possibly insecure) state.',
    },
    {
      kind: 'finding', id: 'EMB-015', category: 'embedded', severity: 'info',
      title: 'RF test / certification mode code present', cwe: null, profiles: EMB,
      compliance: ['RED 2014/53/EU Art. 3.2: spectrum compliance'],
      pattern: /\b(rf_test_mode|cert_test|CONFIG_ESP_PHY_ENABLE_CERT_TEST|tx_continuous|carrier_test)\b/i,
      remediation: 'Ensure RF test modes are compiled out of production firmware. Accidental activation can violate spectrum regulations.',
    },
    // ---- Schematic / PCB checks (KiCad files are text) ----
    {
      kind: 'finding', id: 'EMB-016', category: 'embedded', severity: 'info',
      title: 'Debug header present in board design', cwe: 'CWE-1191', profiles: EMB,
      compliance: [ETSI('5.6-4: disable debug interfaces'), 'EN 18031-1:2024 [ACM: physical interfaces]'],
      filePattern: SCH_EXT,
      pattern: /\b(JTAG|SWD(IO|CLK)?|TC2030|TAG-?CONNECT|SWO|DEBUG_?(HDR|CONN|PORT))\b/i,
      maxReports: 4,
      remediation: 'Plan the production posture for this debug interface: disable/lock it via fuses or option bytes (e.g. STM32 RDP level 2, ESP32 eFuse JTAG disable), or depopulate the header.',
    },
    {
      kind: 'finding', id: 'EMB-017', category: 'embedded', severity: 'info',
      title: 'UART pins broken out in board design', cwe: 'CWE-1191', profiles: EMB,
      compliance: [ETSI('5.6-4')],
      filePattern: SCH_EXT,
      pattern: /\b(UART_?(TX|RX)|TXD?[0-9]?|RXD[0-9]?)\b/,
      maxReports: 2,
      remediation: 'If the UART console ships enabled, ensure it requires authentication and never prints secrets; consider disabling the console in production firmware.',
    },
    // ---- Criteria ----
    {
      kind: 'criterion', id: 'EMB-C01', category: 'embedded', weight: 5, profiles: EMB,
      label: 'Secure boot enabled (verified boot chain)',
      reference: 'CRA (EU) 2024/2847 Annex I Part I(2)(f) / EN 18031-1:2024 [SUM]',
      evaluate(ctx) {
        const on = ctx.helpers.anyContent(/(CONFIG_SECURE_BOOT(_V2)?(_ENABLED)?\s*=\s*y|CONFIG_BOOT_SIGNATURE_TYPE|mcuboot|MCUBOOT|BOOT_SIGNATURE_KEY_FILE|rdp.*level\s*[12]|HAB|high assurance boot|secure[ _-]?boot)/i);
        if (on) return { status: 'pass', evidence: 'Secure-boot configuration or signed bootloader references found.' };
        return { status: 'fail', evidence: 'No secure-boot configuration detected (sdkconfig, MCUboot, RDP, HAB).',
          recommendation: 'Enable verified boot for production: ESP-IDF Secure Boot V2, MCUboot with image signing, STM32 RDP + option bytes, or the vendor equivalent.' };
      },
    },
    {
      kind: 'criterion', id: 'EMB-C02', category: 'embedded', weight: 4, profiles: EMB,
      label: 'Data-at-rest / flash encryption enabled',
      reference: 'ETSI EN 303 645 5.4-1 / CRA Annex I Part I(2)(e)',
      evaluate(ctx) {
        const on = ctx.helpers.anyContent(/(CONFIG_FLASH_ENCRYPTION(_ENABLED)?\s*=\s*y|CONFIG_NVS_ENCRYPTION\s*=\s*y|flash[ _-]?encryption|encrypted (nvs|filesystem|storage))/i);
        if (on) return { status: 'pass', evidence: 'Flash/NVS encryption configuration found.' };
        return { status: 'fail', evidence: 'No at-rest encryption configuration detected.',
          recommendation: 'Enable flash encryption (and NVS encryption for credentials) so a dumped flash image does not yield secrets.' };
      },
    },
    {
      kind: 'criterion', id: 'EMB-C03', category: 'embedded', weight: 5, profiles: EMB,
      label: 'Cryptographically verified (signed) update mechanism',
      reference: 'ETSI EN 303 645 5.3-9/-10 / EN 18031-1:2024 [SUM] / CRA Annex I Part I(2)(c)',
      evaluate(ctx) {
        const ota = ctx.helpers.anyContent(/\b(ota|over[ -]the[ -]air|httpupdate|esp_https_ota|rauc|swupdate|mender|hawkbit|dfu)\b/i);
        const signed = ctx.helpers.anyContent(/(esp_https_ota|image_signing|signed (image|firmware|update)|signature verif|MCUBOOT_SIGN|rauc.*keyring|swupdate.*signed|ed25519|secure ota)/i);
        if (!ota) return { status: 'fail', evidence: 'No update mechanism detected at all.', recommendation: 'Implement a secure update channel. The CRA requires security updates for the support period; a device that cannot update cannot comply.' };
        if (signed) return { status: 'pass', evidence: 'Update mechanism with signing/verification references found.' };
        return { status: 'partial', evidence: 'Update mechanism present but no image-signature verification found.', recommendation: 'Add signature verification of update images (MCUboot, ESP-IDF Secure OTA, RAUC keyring). TLS alone does not protect against a compromised update server.' };
      },
    },
    {
      kind: 'criterion', id: 'EMB-C04', category: 'embedded', weight: 2, profiles: EMB,
      label: 'Anti-rollback protection for firmware versions',
      reference: 'ETSI EN 303 645 5.3 / EN 18031-1:2024 [SUM]',
      evaluate(ctx) {
        const on = ctx.helpers.anyContent(/(CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK\s*=\s*y|anti[ _-]?rollback|rollback protection|security_counter|MCUBOOT_HW_ROLLBACK_PROT)/i);
        if (on) return { status: 'pass', evidence: 'Anti-rollback configuration found.' };
        return { status: 'fail', evidence: 'No anti-rollback protection detected.', recommendation: 'Enable hardware anti-rollback (eFuse counters / MCUboot security counter) so attackers cannot reflash a vulnerable older firmware.' };
      },
    },
    {
      kind: 'criterion', id: 'EMB-C05', category: 'embedded', weight: 4, profiles: EMB,
      label: 'Debug interfaces disabled/locked for production',
      reference: 'ETSI EN 303 645 5.6-4 / CWE-1191',
      evaluate(ctx) {
        const locked = ctx.helpers.anyContent(/(jtag.*(disable|lock|fuse)|disable.*jtag|swd.*lock|RDP.*level\s*[12]|readout protect|CONFIG_ESP32[^\n]*JTAG[^\n]*DISABLE|efuse.*(jtag|debug)|DISABLE_JTAG|APPROTECT)/i);
        if (locked) return { status: 'pass', evidence: 'Debug-interface lockdown references found in code/config/docs.' };
        const hasDebugHdr = (ctx.findings || []).some(f => f.ruleId === 'EMB-016' || f.ruleId === 'EMB-017');
        return {
          status: 'fail',
          evidence: hasDebugHdr ? 'Debug headers present in the board design with no documented lockdown procedure.' : 'No documented procedure for disabling debug access in production.',
          recommendation: 'Document and automate production lockdown: burn JTAG-disable eFuses / set RDP level 2 / enable APPROTECT during factory provisioning.',
        };
      },
    },
    {
      kind: 'criterion', id: 'EMB-C06', category: 'embedded', weight: 3, profiles: EMB,
      label: 'Hardware root of trust / secure element used',
      reference: 'EN 18031-1:2024 [SSM] / CRA Annex I Part I(2)(d)',
      evaluate(ctx) {
        const se = ctx.helpers.anyContent(/\b(ATECC[56]08|SE05[01]|OPTIGA|TPM2?|ATSHA204|secure element|PSA crypto|TrustZone|trusted execution)\b/i);
        if (se) return { status: 'pass', evidence: 'Secure element / hardware root of trust referenced in code or BOM.' };
        return { status: 'fail', evidence: 'No secure element or hardware trust anchor detected.',
          recommendation: 'Consider a secure element (ATECC608, SE050) or MCU TrustZone for device identity keys. It protects credentials even if firmware is compromised.' };
      },
    },
    {
      kind: 'criterion', id: 'EMB-C07', category: 'embedded', weight: 3, profiles: EMB,
      label: 'Per-device unique credentials (no fleet-wide secrets)',
      reference: 'ETSI EN 303 645 5.1-1/-2 / EN 18031-1:2024 [AUM]',
      evaluate(ctx) {
        const bad = (ctx.findings || []).some(f => ['EMB-005', 'SEC-017', 'EMB-009'].includes(f.ruleId));
        if (bad) return { status: 'fail', evidence: 'Hardcoded/default credential findings indicate fleet-wide shared secrets.', recommendation: 'Provision unique per-device credentials at manufacture (per-device certs or derived keys).' };
        const prov = ctx.helpers.anyContent(/(per[ -]device (key|cert|credential)|device provisioning|factory provisioning|unique (password|key) per device|device certificate)/i);
        if (prov) return { status: 'pass', evidence: 'Per-device provisioning references found.' };
        return { status: 'partial', evidence: 'No shared-secret findings, but no per-device provisioning documentation either.', recommendation: 'Document how each device receives unique credentials at the factory.' };
      },
    },
    {
      kind: 'criterion', id: 'EMB-C08', category: 'embedded', weight: 1, profiles: EMB,
      label: 'Hardware watchdog in use',
      reference: 'CRA Annex I Part I(2)(h): resilience',
      evaluate(ctx) {
        const wdt = ctx.helpers.anyContent(/\b(wdt|watchdog|IWDG|esp_task_wdt|wdt_enable|Watchdog\.)/i);
        if (!wdt) return { status: 'fail', evidence: 'No watchdog usage detected.', recommendation: 'Enable the hardware watchdog so hung devices self-recover.' };
        const disabled = (ctx.findings || []).some(f => f.ruleId === 'EMB-014');
        return disabled
          ? { status: 'partial', evidence: 'Watchdog referenced but disabled in places.', recommendation: 'Remove watchdog-disable calls from production builds.' }
          : { status: 'pass', evidence: 'Watchdog usage detected.' };
      },
    },
    {
      kind: 'criterion', id: 'EMB-C09', category: 'embedded', weight: 2, profiles: EMB,
      label: 'Memory protection (MPU/TrustZone/stack canaries) configured',
      reference: 'CRA Annex I Part I(2)(k)',
      evaluate(ctx) {
        const on = ctx.helpers.anyContent(/(CONFIG_COMPILER_STACK_CHECK_MODE_(NORM|STRONG|ALL)|-fstack-protector|ARM_MPU|mpu_config|TrustZone|CONFIG_ARM_TRUSTZONE|CONFIG_USERSPACE)/i);
        if (on) return { status: 'pass', evidence: 'Memory-protection configuration found.' };
        return { status: 'fail', evidence: 'No MPU/stack-protection configuration detected.', recommendation: 'Enable stack canaries and the MPU (Zephyr CONFIG_USERSPACE / ESP-IDF stack check) to contain memory-corruption bugs.' };
      },
    },
    {
      kind: 'criterion', id: 'EMB-C10', category: 'embedded', weight: 1, profiles: EMB,
      label: 'Physical tamper considerations documented',
      reference: 'CRA Annex I Part I(2)(d) / EN 18031-1:2024',
      evaluate(ctx) {
        const t = ctx.helpers.grep(/\b(tamper|conformal|potting|enclosure security|mesh sensor|intrusion switch)\b/i, { paths: /\.(md|rst|txt|adoc)$/i, max: 3 });
        if (t.length) return { status: 'pass', evidence: 'Tamper considerations referenced in ' + t[0].path + '.' };
        return { status: 'fail', evidence: 'No tamper/physical-security documentation found.', recommendation: 'Document the physical threat model: what an attacker with the device in hand can extract, and which mitigations (potting, tamper switches, secure element) apply.' };
      },
    },
  ];
})(globalThis);
