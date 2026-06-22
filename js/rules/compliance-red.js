/* Berkner Tech Security Scanner - EU RED Art. 3.3(d)/(e)/(f) readiness rule pack
 *
 * Scope: internet-connected radio equipment in scope of Delegated Regulation (EU)
 * 2022/30, which activated RED 2014/53/EU Art. 3.3(d) (network protection),
 * 3.3(e) (personal data / privacy) and 3.3(f) (fraud). Mandatory since 1 Aug 2025.
 * Criteria mirror the EN 18031-1/-2/-3:2024 mechanism families (ACM, AUM, SUM,
 * SCM, RLM, LGM, ...). Every rule in this pack is gated on the `radio` profile.
 */
(function (g) {
  'use strict';
  const BT = (g.BTScan = g.BTScan || {});
  BT.rules = BT.rules || {};

  const ART_D = 'RED 2014/53/EU Art. 3.3(d): network protection';
  const ART_E = 'RED 2014/53/EU Art. 3.3(e): protection of personal data and privacy';
  const ART_F = 'RED 2014/53/EU Art. 3.3(f): protection from fraud';
  const DREG = 'Delegated Regulation (EU) 2022/30';
  const EN1 = function (m) { return 'EN 18031-1:2024 (' + m + ')'; };
  const EN2 = function (m) { return 'EN 18031-2:2024 (' + m + ')'; };
  const EN3 = function (m) { return 'EN 18031-3:2024 (' + m + ')'; };
  const NB_NOTE = ' Conformity may be self-assessed when EN 18031-1/-2/-3:2024 are applied in full and without the restrictions listed in the Official Journal; where a restriction applies (e.g. operation possible without a password), involve a notified body for EU-type examination.';

  const RADIO = ['radio'];
  const FW_FILES = /\.(ino|c|cc|cpp|h|hpp|py|rs)$/i;
  const NET_FILES = /\.(ino|c|cc|cpp|h|hpp|py|rs|js|ts|go)$/i;
  // Any non-documentation file - keeps prose in README/docs from being treated as implementation evidence.
  const CODE_PATHS = /^(?!.*\.(?:md|markdown|rst|adoc|txt)$)/i;
  // Non-doc files outside test/example/fixture trees (for default-credential evidence).
  const NON_TEST_CODE = /^(?!.*(?:^|\/)(?:tests?|specs?|__tests__|examples?|samples?|fixtures?|docs?)\/)(?!.*\.(?:md|markdown|rst|adoc|txt)$)/i;

  function helpers(ctx) {
    const H = ctx && ctx.helpers;
    return (H && typeof H.grep === 'function' && typeof H.anyContent === 'function' && typeof H.find === 'function') ? H : null;
  }

  function where(H, re, paths) {
    try {
      const hits = H.grep(re, { paths: paths, max: 1 });
      return hits.length ? (hits[0].path + ':' + hits[0].line) : null;
    } catch (e) { return null; }
  }

  /* 3.3(e) applicability: personal-data processing signals (sensors / mic / camera / location / user accounts). */
  function personalDataSignals(H) {
    const sig = [];
    try {
      if (H.anyContent(/\besp_camera_init\b|\bcamera_config_t\b|\bOV2640\b|\bOV5640\b|\bArduCAM\b|\bgetUserMedia\b/i)) sig.push('camera');
      if (H.anyContent(/\bmicrophone\b|\bINMP441\b|\bSPH0645\b|\bMAX9814\b|\bi2s_mic\w*\b|\bPDM[_ ]?mic/i)) sig.push('microphone');
      if (H.anyContent(/\bTinyGPS\w*\b|\bNMEA\b|\bGNSS\b|\bgeolocation\b|\blatitude\b.{0,60}\blongitude\b/i)) sig.push('location');
      if (H.anyContent(/\buser[_ -]?account\b|\bcreate[_ -]?user\b|\bsign[_ -]?up\b|\buser[_ -]?registration\b|\buser_profile\b/i)) sig.push('user accounts');
    } catch (e) { /* never throw */ }
    return sig;
  }

  /* 3.3(f) applicability: payment / billing / metering signals. */
  function paymentSignal(H) {
    try {
      const re = /\b(stripe|paypal|braintree|payment[_ -]?(intent|gateway|processor|terminal)|checkout[_ -]?session|billing|invoice|smart[ -]?meter(ing)?|tariff|prepaid|top[ -]?up)\b/i;
      const hit = H.grep(re, { max: 1 });
      return hit.length ? (hit[0].path + ':' + hit[0].line + ' ("' + String(hit[0].match).slice(0, 40) + '")') : null;
    } catch (e) { return null; }
  }

  BT.rules.complianceRed = [

    /* =================== CRITERIA - Art. 3.3(d) / EN 18031-1 =================== */

    {
      kind: 'criterion', id: 'RED-01', category: 'red', weight: 4, profiles: RADIO,
      label: 'EN 18031-1 [ACM] Access control on network and configuration interfaces',
      reference: ART_D + ' / ' + EN1('ACM') + ' / ' + DREG,
      evaluate(ctx) {
        const H = helpers(ctx);
        if (!H) return { status: 'fail', evidence: 'Scanner context unavailable.' };
        const srvAt = where(H, /\bAsyncWebServer\b|\bESP8266WebServer\b|\bWebServer\s+\w+\s*\(\s*\d+\s*\)|\bhttpd_start\s*\(|\bhttpd_register_uri_handler\b|\bserver\.on\s*\(\s*["']\//, NET_FILES);
        if (!srvAt) return { status: 'na', evidence: 'No network/configuration management interface detected in source. ACM cannot be assessed from this repository.' };
        const authAt = where(H, /\brequestAuthentication\s*\(|\bauthenticate\s*\(|\bcheck_?auth\w*\s*\(|basic_?auth|digest_?auth|\bauth_required\b|X-Api-Key|["']Authorization["']|session[_ ]?token/i, NET_FILES);
        if (authAt) return { status: 'pass', evidence: 'Management interface (' + srvAt + ') with access-control signals (' + authAt + ').' };
        return {
          status: 'fail',
          evidence: 'Network management interface found (' + srvAt + ') but no authentication / access-control mechanism detected anywhere in source.',
          recommendation: 'Require authentication on every network-reachable configuration interface (e.g. ESPAsyncWebServer request->authenticate(), session tokens, or mTLS) before state-changing operations. EN 18031-1 ACM is a conformity prerequisite under Art. 3.3(d).' + NB_NOTE,
        };
      },
    },
    {
      kind: 'criterion', id: 'RED-02', category: 'red', weight: 5, profiles: RADIO,
      label: 'EN 18031-1 [AUM] No universal default passwords',
      reference: ART_D + ' / ' + EN1('AUM') + ' / ' + DREG,
      evaluate(ctx) {
        const H = helpers(ctx);
        if (!H) return { status: 'fail', evidence: 'Scanner context unavailable.' };
        const fnd = Array.isArray(ctx.findings) ? ctx.findings : [];
        const cred = fnd.filter(function (f) {
          return f && (f.ruleId === 'SEC-009' || f.ruleId === 'SEC-017' || /default\s+(password|credential)/i.test(String(f.title || '')));
        });
        if (cred.length) {
          const list = cred.slice(0, 3).map(function (f) { return f.ruleId + ' @ ' + (f.file || '?'); }).join(', ');
          return {
            status: 'fail',
            evidence: 'Hardcoded/default credential findings present: ' + list + (cred.length > 3 ? ' ...' : '') + '. Universal credentials baked into firmware fail EN 18031-1 AUM.',
            recommendation: 'Remove all factory-universal credentials; provision a unique per-device password (printed on label / derived per unit) or force credential setup on first use.' + NB_NOTE,
          };
        }
        const defAt = where(H, /\b(password|passwd|pwd|pass)\s*[:=]\s*["'](admin|root|password|default|guest|letmein|12345\d*|admin123)["']/i, NON_TEST_CODE);
        if (defAt) {
          return {
            status: 'fail',
            evidence: 'Universal default credential assignment found at ' + defAt + '.',
            recommendation: 'Eliminate the shared default; generate a unique per-device credential at manufacturing or first boot and require the user to change it.' + NB_NOTE,
          };
        }
        const uniqAt = where(H, /\b(random|generate)\w*.{0,20}password|password.{0,20}(random|generated)\b|per[ -]?device.{0,30}(password|credential)|force.{0,30}password.{0,15}change|first[ -]?(boot|login|use).{0,40}(password|credential)/i);
        if (uniqAt) return { status: 'pass', evidence: 'No universal default credentials detected; per-device / first-use credential provisioning signals at ' + uniqAt + '.' };
        return {
          status: 'partial',
          evidence: 'No universal default credentials detected in source, but no evidence of per-device unique credentials or forced first-use setup either.',
          recommendation: 'Document and implement per-device unique credentials (or mandatory setup on first use) so EN 18031-1 AUM can be demonstrated in the technical file.' + NB_NOTE,
        };
      },
    },
    {
      kind: 'criterion', id: 'RED-03', category: 'red', weight: 5, profiles: RADIO,
      label: 'EN 18031-1 [SUM] Secure (signed and verified) update mechanism',
      reference: ART_D + ' / ' + EN1('SUM') + ' / ' + DREG,
      evaluate(ctx) {
        const H = helpers(ctx);
        if (!H) return { status: 'fail', evidence: 'Scanner context unavailable.' };
        const updAt = where(H, /\bArduinoOTA\b|\besp_https_ota\b|\besp_ota_(begin|write|end|set_boot_partition)\b|\bUpdate\.(begin|write|writeStream)\s*\(|\bESPhttpUpdate\b|\bhttpUpdate\b|\bmcuboot\b|\bswupdate\b|\brauc\b|\bmender\b|\bhawkbit\b|\bfota\b/i, CODE_PATHS);
        const sigAt = where(H, /\besp_secure_boot\b|CONFIG_SECURE_BOOT\w*=y|CONFIG_SECURE_SIGNED_\w+=y|\bimgtool\b|MCUBOOT_SIGNATURE|signature.{0,30}verif|verif(y|ication).{0,30}signature|\bmbedtls_pk_verify\b|\buECC_verify\b|\bed25519_verify\b|\bcrypto_sign_verify\w*\b/i, CODE_PATHS);
        if (updAt && sigAt) return { status: 'pass', evidence: 'Update mechanism (' + updAt + ') with signature verification / secure-boot signals (' + sigAt + ').' };
        if (updAt) {
          return {
            status: 'fail',
            evidence: 'Firmware update mechanism found (' + updAt + ') but no image signature verification or secure-boot configuration detected.',
            recommendation: 'Sign firmware images (e.g. MCUboot/imgtool ed25519, ESP-IDF Secure Boot v2 + signed app images) and verify the signature on-device before applying any update.' + NB_NOTE,
          };
        }
        if (sigAt) {
          return {
            status: 'partial',
            evidence: 'Signature/secure-boot signals (' + sigAt + ') but no update mechanism detected in source.',
            recommendation: 'Document the update path in the technical file; an internet-connected radio device without a secure update mechanism cannot demonstrate EN 18031-1 SUM.',
          };
        }
        return {
          status: 'fail',
          evidence: 'No firmware update mechanism detected.',
          recommendation: 'Implement a secure update mechanism with signed and on-device-verified images (MCUboot, ESP-IDF esp_https_ota + Secure Boot, Mender/RAUC/SWUpdate for Linux). This is required for EN 18031-1 SUM and CRA security-update obligations.' + NB_NOTE,
        };
      },
    },
    {
      kind: 'criterion', id: 'RED-04', category: 'red', weight: 4, profiles: RADIO,
      label: 'EN 18031-1 [SCM] Management/communication traffic protected with TLS/DTLS',
      reference: ART_D + ' / ' + EN1('SCM') + ' / ' + DREG,
      evaluate(ctx) {
        const H = helpers(ctx);
        if (!H) return { status: 'fail', evidence: 'Scanner context unavailable.' };
        const tlsAt = where(H, /\bWiFiClientSecure\b|\bBearSSL\b|\bmbedtls_ssl_\w+|\besp_tls\b|\bwolfSSL\b|\bsetCACert\s*\(|mqtts:\/\/|coaps:\/\/|wss:\/\/|\bDTLS\b|["']https:\/\//, NET_FILES);
        const clearAt = where(H, /["']mqtt:\/\/|(mqtt|broker)\w*.{0,40}\b1883\b|["']http:\/\/(?!localhost\b|127\.|0\.0\.0\.0|(?:www\.)?w3\.org|schemas?\.|xmlns\.|json-schema\.org|(?:www\.)?apache\.org|example\.(?:com|org|net))/i, NET_FILES);
        if (tlsAt && !clearAt) return { status: 'pass', evidence: 'TLS/DTLS usage detected (' + tlsAt + '); no cleartext management endpoints found.' };
        if (tlsAt && clearAt) {
          return {
            status: 'partial',
            evidence: 'TLS in use (' + tlsAt + ') but cleartext endpoints also present (' + clearAt + ').',
            recommendation: 'Migrate remaining management/telemetry channels to TLS or DTLS (HTTPS, MQTTS on 8883, CoAPs) with server certificate validation.',
          };
        }
        const netAt = where(H, /\bWiFiClient\b|\bHTTPClient\b|\bPubSubClient\b|\besp_http_client\b|\brequests\.(get|post)\s*\(|\bsocket\.connect\b/i, NET_FILES);
        if (clearAt || netAt) {
          return {
            status: 'fail',
            evidence: 'Network client code present (' + (clearAt || netAt) + ') with no TLS/DTLS usage detected.',
            recommendation: 'Protect all management and telemetry traffic with TLS 1.2+/DTLS and validate the server certificate (pinned CA on constrained devices), per EN 18031-1 SCM.' + NB_NOTE,
          };
        }
        return { status: 'na', evidence: 'No network client/management traffic detected in source. SCM cannot be assessed from this repository.' };
      },
    },
    {
      kind: 'criterion', id: 'RED-05', category: 'red', weight: 2, profiles: RADIO,
      label: 'EN 18031-1 [RLM] Network resilience: reconnect backoff and rate limiting',
      reference: ART_D + ' / ' + EN1('RLM') + ' / ' + DREG,
      evaluate(ctx) {
        const H = helpers(ctx);
        if (!H) return { status: 'fail', evidence: 'Scanner context unavailable.' };
        const connAt = where(H, /\bWiFi\.begin\s*\(|\besp_wifi_connect\s*\(|\breconnect\s*\(|\bmqtt\w*\.connect\b|\bclient\.connect\s*\(/i, FW_FILES);
        if (!connAt) return { status: 'na', evidence: 'No connection/reconnection logic detected in firmware source.' };
        const boAt = where(H, /\bbackoff\b|retry_?(delay|interval|backoff|count)|reconnect_?(interval|delay|backoff)|max_?(retries|reconnect|attempts)|rate[ _-]?limit|cooldown/i, FW_FILES);
        if (boAt) return { status: 'pass', evidence: 'Reconnect logic (' + connAt + ') with backoff/rate-limiting signals (' + boAt + ').' };
        return {
          status: 'fail',
          evidence: 'Reconnect logic present (' + connAt + ') without visible backoff or rate limiting. Tight reconnect loops can flood networks after outages.',
          recommendation: 'Add exponential backoff with jitter and a retry cap to Wi-Fi/MQTT/cloud reconnection paths (EN 18031-1 RLM: resilience against network overload).',
        };
      },
    },
    {
      kind: 'criterion', id: 'RED-06', category: 'red', weight: 1, profiles: RADIO,
      label: 'EN 18031-1 [LGM] Security event logging',
      reference: ART_D + ' / ' + EN1('LGM') + ' / ' + DREG,
      evaluate(ctx) {
        const H = helpers(ctx);
        if (!H) return { status: 'fail', evidence: 'Scanner context unavailable.' };
        const secLogAt = where(H, /\b(ESP_LOG[EWI]|syslog|log(ger)?\.(error|warn(ing)?|info|critical)|LOG_(ERR|WRN|WARNING|INF)|Serial\.print(ln)?)\b[^\n]{0,120}\b(auth|login|password|credential|denied|unauthori[sz]ed|pairing|lockout)\b/i, CODE_PATHS);
        if (secLogAt) return { status: 'pass', evidence: 'Security-relevant event logging detected (' + secLogAt + ').' };
        const logFwAt = where(H, /\bESP_LOG[EWIDV]\b|\bsyslog\b|\bLOG_MODULE_REGISTER\b|\blog(ger)?\.(error|warn)/i, CODE_PATHS);
        if (logFwAt) {
          return {
            status: 'partial',
            evidence: 'Logging framework present (' + logFwAt + ') but no security-event logging (auth failures, access denials, pairing events) identified.',
            recommendation: 'Log authentication failures, configuration changes and pairing events with timestamps so users/operators can detect compromise (EN 18031-1 LGM).',
          };
        }
        return {
          status: 'fail',
          evidence: 'No logging framework or security event logging detected.',
          recommendation: 'Add at least minimal security event logging (failed logins, update attempts, factory resets) retrievable by the user, per EN 18031-1 LGM.',
        };
      },
    },

    /* =================== CRITERIA - Art. 3.3(e) / EN 18031-2 =================== */

    {
      kind: 'criterion', id: 'RED-07', category: 'red', weight: 3, profiles: RADIO,
      label: 'EN 18031-2 Personal data encrypted at rest',
      reference: ART_E + ' / ' + EN2('SSM: secure storage of personal data') + ' / ' + DREG,
      evaluate(ctx) {
        const H = helpers(ctx);
        if (!H) return { status: 'fail', evidence: 'Scanner context unavailable.' };
        const pd = personalDataSignals(H);
        if (!pd.length) return { status: 'na', evidence: 'No personal-data processing signals (camera/microphone/location/user accounts) detected. EN 18031-2 is not applicable to this repository.' };
        const encAt = where(H, /\bnvs_flash_secure_init\b|NVS_ENCRYPTION|CONFIG_SECURE_FLASH_ENC_ENABLED=y|\besp_flash_enc\w*\b|SQLCipher|EncryptedSharedPreferences|\bKeyStore\b|\bKeychain\b|\bSecItemAdd\b|[Ee]ncrypt\w*.{0,30}(?:[Ss]torage|at[ -][Rr]est|NVS|nvs|EEPROM|eeprom|[Ff]ilesystem|[Dd]atabase)/, CODE_PATHS);
        if (encAt) return { status: 'pass', evidence: 'Personal data processed (' + pd.join(', ') + '); encrypted-storage signals at ' + encAt + '.' };
        return {
          status: 'fail',
          evidence: 'Personal data processed (' + pd.join(', ') + ') but no encrypted-at-rest storage mechanism detected.',
          recommendation: 'Encrypt stored personal data (ESP-IDF NVS encryption + flash encryption, Android EncryptedSharedPreferences/Keystore, SQLCipher). EN 18031-2 requires confidentiality protection of stored personal data under Art. 3.3(e).' + NB_NOTE,
        };
      },
    },
    {
      kind: 'criterion', id: 'RED-08', category: 'red', weight: 2, profiles: RADIO,
      label: 'EN 18031-2 User data deletion / factory reset capability',
      reference: ART_E + ' / ' + EN2('DLM: deletion of personal data') + ' / ' + DREG,
      evaluate(ctx) {
        const H = helpers(ctx);
        if (!H) return { status: 'fail', evidence: 'Scanner context unavailable.' };
        const pd = personalDataSignals(H);
        if (!pd.length) return { status: 'na', evidence: 'No personal-data processing signals detected. Deletion requirement not applicable.' };
        const rstAt = where(H, /\bfactory[_ -]?reset\b|\bfactoryReset\b|\bnvs_flash_erase\s*\(|\berase[_ -]?(config|all|user|data|settings)\b|\bwipe[_ -]?(data|user|all)\b|\bSPIFFS\.format\s*\(|\bLittleFS\.format\s*\(|\bESP\.eraseConfig\s*\(|\bdelete[_ -]?(account|user[_ -]?data)\b/i, CODE_PATHS);
        if (rstAt) return { status: 'pass', evidence: 'Personal data processed (' + pd.join(', ') + '); user-data deletion / factory-reset path at ' + rstAt + '.' };
        return {
          status: 'fail',
          evidence: 'Personal data processed (' + pd.join(', ') + ') but no user-data deletion or factory-reset capability detected.',
          recommendation: 'Provide a user-accessible factory reset that erases all stored personal data (including NVS/filesystem partitions and cloud tokens), per the EN 18031-2 deletion mechanism under Art. 3.3(e).',
        };
      },
    },
    {
      kind: 'criterion', id: 'RED-09', category: 'red', weight: 3, profiles: RADIO,
      label: 'EN 18031-2 BLE pairing secured (no Just Works for personal data)',
      reference: ART_E + ' / ' + EN2('secure communication') + ' / ' + DREG,
      evaluate(ctx) {
        const H = helpers(ctx);
        if (!H) return { status: 'fail', evidence: 'Scanner context unavailable.' };
        const bleAt = where(H, /\bBLEDevice\b|\bNimBLE\w*\b|\besp_ble_\w+|\bBluetoothGatt\w*\b|\bCBPeripheralManager\b|\bCBCentralManager\b|\bbluepy\b|\bbleak\b/, CODE_PATHS);
        if (!bleAt) return { status: 'na', evidence: 'No BLE stack usage detected. BLE pairing requirement not applicable.' };
        const fnd = Array.isArray(ctx.findings) ? ctx.findings : [];
        const jw = fnd.filter(function (f) {
          return f && (String(f.ruleId || '') === 'RED-F02' || /just[ -]?works/i.test(String(f.title || '')));
        });
        if (jw.length) {
          return {
            status: 'fail',
            evidence: 'BLE in use (' + bleAt + ') and unencrypted/Just-Works GATT findings present (' + jw[0].ruleId + ' @ ' + (jw[0].file || '?') + ').',
            recommendation: 'Use LE Secure Connections with MITM protection (passkey or numeric comparison) and encrypted GATT permissions for characteristics carrying personal data.' + NB_NOTE,
          };
        }
        const secAt = where(H, /ESP_LE_AUTH_REQ_SC_MITM_BOND|ESP_LE_AUTH_REQ_MITM|ESP_GATT_PERM_(READ|WRITE)_ENC\w*|PERMISSION_(READ|WRITE)_ENCRYPTED\w*|setSecurityAuth\s*\(\s*(?:true|1)\s*,\s*(?:true|1)\b|setSecurityAuth\s*\([^)]{0,60}MITM|\bpasskey\b|numeric[ _-]?comparison/i, CODE_PATHS);
        if (secAt) return { status: 'pass', evidence: 'BLE in use (' + bleAt + ') with secured pairing / encrypted GATT signals (' + secAt + ').' };
        const jwAt = where(H, /\bESP_LE_AUTH_NO_BOND\b|\bESP_LE_AUTH_BOND\b|setSecurityAuth\s*\(\s*(?:false|0)\b|setSecurityAuth\s*\(\s*(?:true|1)\s*,\s*(?:false|0)\b/, CODE_PATHS);
        if (jwAt) {
          return {
            status: 'fail',
            evidence: 'BLE pairing explicitly configured without MITM protection (Just Works) at ' + jwAt + '.',
            recommendation: 'Switch to ESP_LE_AUTH_REQ_SC_MITM_BOND (or platform equivalent) with passkey/numeric-comparison pairing and encrypted characteristic permissions.',
          };
        }
        return {
          status: 'partial',
          evidence: 'BLE in use (' + bleAt + ') but no pairing-security configuration found. Most stacks default to unauthenticated Just Works pairing.',
          recommendation: 'Explicitly configure LE Secure Connections with MITM protection and encrypted GATT permissions; document the pairing model in the EN 18031-2 assessment.',
        };
      },
    },

    /* =================== CRITERIA - Art. 3.3(f) / EN 18031-3 =================== */

    {
      kind: 'criterion', id: 'RED-10', category: 'red', weight: 3, profiles: RADIO,
      label: 'EN 18031-3 Transaction authentication for payment/billing operations',
      reference: ART_F + ' / ' + EN3('authentication of transactions') + ' / ' + DREG,
      evaluate(ctx) {
        const H = helpers(ctx);
        if (!H) return { status: 'fail', evidence: 'Scanner context unavailable.' };
        const pay = paymentSignal(H);
        if (!pay) return { status: 'na', evidence: 'No payment/billing/metering functionality detected. EN 18031-3 is not applicable to this repository.' };
        const authAt = where(H, /three[ _-]?d[ _-]?secure|\b3ds\b|strong[ -]customer[ -]authentication|\bSCA\b|\bOTP\b|one[ -]?time[ -]?(password|code)|two[ -]?factor|\b2FA\b|\bTOTP\b|payment.{0,30}(confirm|authoris|authoriz|authentic)|transaction.{0,30}(sign|authenticat|confirm)|\bpin[_ -]?(code|entry|verif\w+)\b|\b(verify|validate|check)[_ -]?pin\b/i, CODE_PATHS);
        if (authAt) return { status: 'pass', evidence: 'Payment functionality (' + pay + ') with transaction-authentication signals (' + authAt + ').' };
        return {
          status: 'fail',
          evidence: 'Payment/billing functionality detected (' + pay + ') but no transaction authentication (SCA/3-D Secure/OTP/PIN confirmation) found.',
          recommendation: 'Authenticate monetary transactions before execution (3-D Secure / OTP / PIN or biometric confirmation). EN 18031-3 requires fraud protection for payment-capable radio equipment under Art. 3.3(f).' + NB_NOTE,
        };
      },
    },
    {
      kind: 'criterion', id: 'RED-11', category: 'red', weight: 2, profiles: RADIO,
      label: 'EN 18031-3 Billing/metering data integrity protection',
      reference: ART_F + ' / ' + EN3('integrity of billing data') + ' / ' + DREG,
      evaluate(ctx) {
        const H = helpers(ctx);
        if (!H) return { status: 'fail', evidence: 'Scanner context unavailable.' };
        const pay = paymentSignal(H);
        if (!pay) return { status: 'na', evidence: 'No payment/billing/metering functionality detected. Billing-integrity requirement not applicable.' };
        const intAt = where(H, /(sign(ed|ing)?|signature|hmac).{0,30}(invoice|billing|meter|usage|transaction|record|receipt)|(invoice|billing|meter(ing)?|usage|transaction|receipt).{0,30}(hmac|signature|signed|integrity|tamper)/i, CODE_PATHS);
        if (intAt) return { status: 'pass', evidence: 'Billing functionality (' + pay + ') with integrity-protection signals (' + intAt + ').' };
        const genAt = where(H, /\bhmac\b|audit[ -]?(log|trail)|append[ -]?only|\bmerkle\b/i, CODE_PATHS);
        if (genAt) {
          return {
            status: 'partial',
            evidence: 'Billing functionality present (' + pay + '); generic integrity mechanisms found (' + genAt + ') but not demonstrably applied to billing/metering records.',
            recommendation: 'Apply MAC/signature protection specifically to billing and metering records end-to-end, and document it in the EN 18031-3 assessment.',
          };
        }
        return {
          status: 'fail',
          evidence: 'Billing/metering functionality detected (' + pay + ') with no integrity protection (HMAC/signatures/audit trail) found.',
          recommendation: 'Protect billing and usage records against tampering with HMACs or digital signatures and an auditable record trail, per EN 18031-3 under Art. 3.3(f).',
        };
      },
    },

    /* =================== CRITERION - conformity documentation =================== */

    {
      kind: 'criterion', id: 'RED-12', category: 'red', weight: 3, profiles: RADIO,
      label: 'RED conformity documentation references an EN 18031 assessment',
      reference: 'RED 2014/53/EU Art. 3.3(d)/(e)/(f) / EN 18031-1/-2/-3:2024 / ' + DREG,
      evaluate(ctx) {
        const H = helpers(ctx);
        if (!H) return { status: 'fail', evidence: 'Scanner context unavailable.' };
        let enRef = null;
        try {
          enRef = H.find(/18031/)[0] || null;
        } catch (e) { enRef = null; }
        const enAt = enRef || where(H, /EN[ _-]?18031/i);
        if (enAt) return { status: 'pass', evidence: 'EN 18031 referenced in the repository (' + enAt + '). Assessment documentation appears to exist.' };
        const redAt = where(H, /2014\/53\/EU|radio equipment directive|declaration of conformity/i);
        if (redAt) {
          return {
            status: 'partial',
            evidence: 'RED / Declaration of Conformity referenced (' + redAt + ') but no EN 18031 assessment documentation found.',
            recommendation: 'Map each EN 18031-1/-2/-3:2024 mechanism (ACM, AUM, SUM, SCM, RLM, LGM, ...) to your implementation in the technical documentation; Art. 3.3(d)/(e)/(f) apply since 1 Aug 2025 via ' + DREG + '.' + NB_NOTE,
          };
        }
        return {
          status: 'fail',
          evidence: 'No reference to RED 2014/53/EU, EN 18031 or a Declaration of Conformity found in the repository.',
          recommendation: 'Create technical documentation mapping the product to EN 18031-1 (and -2/-3 where personal data or payments are involved) and prepare an EU Declaration of Conformity.' + NB_NOTE,
        };
      },
    },

    /* =================== FINDINGS =================== */

    {
      kind: 'finding', id: 'RED-F01', category: 'red', severity: 'medium', profiles: RADIO,
      title: 'Open Wi-Fi configuration access point (softAP without password)', cwe: 'CWE-306',
      compliance: [ART_D, EN1('ACM: access control on configuration interfaces'), DREG],
      filePattern: /\.(ino|c|cc|cpp|h|hpp|py)$/i,
      excludePattern: /(^|\/)(test|tests|spec|specs|__tests__|examples?|samples?|docs?)\//i,
      pattern: /\bsoftAP\s*\(\s*(?:"[^"]*"|[A-Za-z_][\w.]*(?:\(\s*\))?)\s*\)|\bsoftAP\s*\(\s*(?:"[^"]*"|[A-Za-z_][\w.]*(?:\(\s*\))?)\s*,\s*(?:""|NULL|nullptr|0)\s*[,)]|\.authmode\s*=\s*WIFI_AUTH_OPEN\b|\bauthmode\s*=\s*(?:network\.)?AUTH_OPEN\b/,
      remediation: 'Protect the configuration access point with WPA2 (softAP(ssid, password) using a unique per-device password of 8+ characters), or gate the portal behind a physical-presence trigger (button press) and disable it automatically after provisioning. EN 18031-1 ACM requires access control on configuration interfaces.',
    },
    {
      kind: 'finding', id: 'RED-F02', category: 'red', severity: 'medium', profiles: RADIO,
      title: 'BLE characteristic writable without link-encryption requirement', cwe: 'CWE-311',
      compliance: [ART_E, EN2('secure communication: BLE pairing/encryption'), DREG],
      filePattern: /\.(java|kt|c|cc|cpp|h|hpp|ino)$/i,
      excludePattern: /(^|\/)(test|tests|spec|specs|__tests__|examples?|samples?|docs?)\//i,
      pattern: /\bBluetoothGatt(?:Characteristic|Descriptor)\.PERMISSION_WRITE\b|\bESP_GATT_PERM_WRITE\b|\bNIMBLE_PROPERTY::WRITE\b/,
      remediation: 'Require an encrypted (and ideally MITM-authenticated) link for writable GATT characteristics: PERMISSION_WRITE_ENCRYPTED / PERMISSION_WRITE_ENCRYPTED_MITM on Android, ESP_GATT_PERM_WRITE_ENC_MITM on ESP-IDF, NIMBLE_PROPERTY::WRITE_ENC on NimBLE. Unencrypted writable characteristics allow nearby attackers to reconfigure the device or inject data.',
    },
    {
      kind: 'finding', id: 'RED-F03', category: 'red', severity: 'info', profiles: RADIO,
      title: 'RF regulatory-domain / transmit-power override detected',
      compliance: ['RED 2014/53/EU Art. 3.2: effective and efficient use of radio spectrum'],
      filePattern: /\.(sh|bash|zsh|c|cc|cpp|h|hpp|ino|py|rs|js|ts|go|cmake|mk|conf|cfg|dts|dtsi|overlay)$/i,
      pattern: /\biw\s+reg\s+set\s+\w+|\bLoRa\.setTxPower\s*\(\s*(?:1[7-9]|2\d)\b|\bLMIC_setDrTxpow\s*\(\s*[^,)]{1,20},\s*(?:1[7-9]|2\d)\b|\b(?:region|country)[_-]?code[_-]?override\b|\bCFG80211_CERTIFICATION_ONUS\b/i,
      remediation: 'Verify that transmit power and regulatory-domain settings stay within the limits of every region the device ships to (e.g. 14 dBm ERP on most EU868 LoRa channels). Regulatory overrides can break RED Art. 3.2 spectrum conformity even when the Art. 3.3 security requirements are met.',
    },
    {
      kind: 'finding', id: 'RED-F04', category: 'red', severity: 'medium', profiles: RADIO,
      title: 'Unauthenticated management endpoint exposed by radio-device firmware', cwe: 'CWE-306',
      compliance: [ART_D, EN1('ACM: access control on management interfaces'), DREG],
      filePattern: /\.(ino|c|cc|cpp|h|hpp)$/i,
      excludePattern: /(^|\/)(test|tests|spec|specs|__tests__|examples?|samples?|docs?)\//i,
      check(file, ctx) {
        const out = [];
        try {
          if (!file || typeof file.content !== 'string' || !Array.isArray(file.lines)) return out;
          // Conservative: if the file shows ANY authentication mechanism, assume routes are protected.
          if (/requestAuthentication|authenticate\s*\(|check_?auth|basic_?auth|digest_?auth|api[_-]?key|Authorization|session|token|login/i.test(file.content)) return out;
          const ROUTE_RE = /\.on\s*\(\s*["']\/(?:config(?:ure)?|admin|setting(?:s)?|setup|update|upgrade|ota|reboot|restart|reset|factory\w*|wifi|provision|params?)[^"']*["']|\.uri\s*=\s*["']\/(?:config(?:ure)?|admin|setting(?:s)?|setup|update|upgrade|ota|reboot|restart|reset|factory\w*|wifi|provision|params?)[^"']*["']/i;
          for (let i = 0; i < file.lines.length; i++) {
            const line = file.lines[i];
            if (typeof line !== 'string' || line.length > 2000) continue;
            const m = ROUTE_RE.exec(line);
            if (m) out.push({ line: i + 1, excerpt: line.trim(), message: 'Management route registered with no authentication mechanism anywhere in ' + (file.path || 'this file') });
          }
        } catch (e) { /* never throw */ }
        return out;
      },
      remediation: 'Authenticate every management-plane endpoint (configuration, OTA trigger, reboot, factory reset) before processing the request, e.g. request->authenticate() with per-device credentials, or a session token issued after login. Unauthenticated management endpoints on radio equipment fail EN 18031-1 ACM.',
    },
    {
      kind: 'finding', id: 'RED-F05', category: 'red', severity: 'medium', profiles: RADIO,
      title: 'Secure-update / TLS protections disabled in firmware build configuration', cwe: 'CWE-494',
      compliance: [ART_D, EN1('SUM/SCM: secure update and secure communication'), DREG],
      filePattern: /(^|\/)(sdkconfig(\.[\w.-]+)?|prj\.conf|[\w.-]*defconfig|\.config)$/i,
      pattern: /^\s*CONFIG_(ESP_HTTPS_OTA_ALLOW_HTTP|OTA_ALLOW_HTTP|BOOT_SIGNATURE_TYPE_NONE|ESP_TLS_INSECURE|ESP_TLS_SKIP_SERVER_CERT_VERIFY)\s*=\s*y\b/,
      remediation: 'Remove these build options: require HTTPS for OTA (drop CONFIG_ESP_HTTPS_OTA_ALLOW_HTTP), enable image signature verification (never CONFIG_BOOT_SIGNATURE_TYPE_NONE), and keep TLS server-certificate verification on. These flags silently disable the EN 18031-1 SUM/SCM protections the device must demonstrate.',
    },
    {
      kind: 'finding', id: 'RED-F06', category: 'red', severity: 'medium', profiles: RADIO,
      title: 'Firmware OTA update fetched over cleartext HTTP', cwe: 'CWE-319',
      compliance: [ART_D, EN1('SUM: secure update mechanism'), DREG],
      filePattern: /\.(ino|c|cc|cpp|h|hpp|py|rs)$/i,
      excludePattern: /(^|\/)(test|tests|spec|specs|__tests__|examples?|samples?|docs?)\//i,
      pattern: /\b(?:ESPhttpUpdate|httpUpdate)\.update\s*\([^)]{0,120}["']http:\/\/(?!localhost\b|127\.|0\.0\.0\.0)|\b(?:ota|firmware|fw)_?(?:url|server|endpoint|host)\w*\s*[:=]\s*["']http:\/\/(?!localhost\b|127\.|0\.0\.0\.0)/i,
      remediation: 'Fetch firmware images over HTTPS with server-certificate validation AND verify an image signature on-device before applying the update. A cleartext update channel lets an on-path attacker replace the firmware, and an unsigned, unencrypted OTA channel fails EN 18031-1 SUM.',
    },
  ];
})(globalThis);
