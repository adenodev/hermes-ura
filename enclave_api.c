/*
 * Hermes URA — Enclave API Implementation
 *
 * System call surface exported to the browser Web Worker.
 * Uses the shared WASM/JS bridge for crypto, storage, and network.
 * All sensitive operations (key derivation, encrypt, decrypt, sign)
 * route through the Web Crypto API via the bridge.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <emscripten.h>
#include <emscripten/asyncify.h>

#include "uracil/common.h"
#include "uracil/platform.h"
#include "wasm_bridge.h"
#include "enclave_api.h"

/* ── Internal state ─────────────────────────────────────────────── */

static bool g_initialized = false;
static uint8_t g_enc_key[32];
static uint8_t g_hmac_key[32];
static char g_session_id[128];
static char g_session_key[512];
static char g_uid[128];
static uint32_t g_event_counter = 0;

/* ── JWT Parsing ────────────────────────────────────────────────── */

ur_status hermes_parse_jwt(const char *jwt,
                           char *session_id, size_t sid_len,
                           char *session_key, size_t sk_len) {
    if (!jwt || !session_id || !session_key) return UR_INVALID_ARGUMENT;

    const char *dot1 = strchr(jwt, '.');
    if (!dot1) return UR_INVALID_ARGUMENT;
    const char *dot2 = strchr(dot1 + 1, '.');
    if (!dot2) return UR_INVALID_ARGUMENT;

    size_t payload_b64_len = (size_t)(dot2 - dot1 - 1);
    char *payload_b64 = (char *)malloc(payload_b64_len + 1);
    if (!payload_b64) return UR_OUT_OF_MEMORY;
    memcpy(payload_b64, dot1 + 1, payload_b64_len);
    payload_b64[payload_b64_len] = '\0';

    /* Convert base64url to standard base64 for decode */
    for (size_t i = 0; i < payload_b64_len; i++) {
        if (payload_b64[i] == '-') payload_b64[i] = '+';
        if (payload_b64[i] == '_') payload_b64[i] = '/';
    }

    size_t dec_len = payload_b64_len * 3 / 4 + 4;
    char *payload_json = (char *)malloc(dec_len + 1);
    if (!payload_json) { free(payload_b64); return UR_OUT_OF_MEMORY; }

    int out_len = hermes_b64_decode(payload_b64, payload_b64_len,
                                    (uint8_t *)payload_json, dec_len);
    free(payload_b64);
    if (out_len < 0) { free(payload_json); return UR_ERROR; }
    payload_json[out_len] = '\0';

    /* Extract "jti" and "sub" from JSON */
    char jti[256] = {0};
    char sub[256] = {0};

    const char *p = payload_json;
    while (*p) {
        if (*p == '"') {
            p++;
            const char *key_start = p;
            const char *key_end = strchr(p, '"');
            if (!key_end) break;
            size_t key_len = (size_t)(key_end - key_start);

            p = key_end + 1;
            p = strchr(p, ':');
            if (!p) break;
            p++;
            while (*p == ' ' || *p == '\t' || *p == '\n') p++;
            if (*p != '"') { p++; continue; }
            p++;
            const char *val_start = p;
            const char *val_end = strchr(p, '"');
            if (!val_end) break;
            size_t val_len = (size_t)(val_end - val_start);

            if (key_len == 3 && strncmp(key_start, "jti", 3) == 0 && val_len < 256) {
                memcpy(jti, val_start, val_len);
                jti[val_len] = '\0';
            } else if (key_len == 3 && strncmp(key_start, "sub", 3) == 0 && val_len < 256) {
                memcpy(sub, val_start, val_len);
                sub[val_len] = '\0';
            }
            p = val_end + 1;
        } else {
            p++;
        }
    }

    free(payload_json);

    if (jti[0]) {
        snprintf(session_id, sid_len, "%s", jti);
    } else if (sub[0]) {
        snprintf(session_id, sid_len, "%s", sub);
    } else {
        snprintf(session_id, sid_len, "unknown");
    }

    snprintf(session_key, sk_len, "%s:%s", jwt, session_id);
    return UR_OK;
}

/* ── HKDF Key Derivation ────────────────────────────────────────── */

ur_status hermes_derive_key(const uint8_t *secret, size_t secret_len,
                            const uint8_t *salt, size_t salt_len,
                            const char *context,
                            uint8_t *out_key) {
    char secret_b64[1024], salt_b64[256], result_b64[64];

    hermes_b64_encode(secret, secret_len, secret_b64, sizeof(secret_b64));
    hermes_b64_encode(salt, salt_len, salt_b64, sizeof(salt_b64));

    int r = js_crypto_hkdf_derive(secret_b64, salt_b64, context,
                                   result_b64, sizeof(result_b64));
    if (r <= 0) return UR_ERROR;

    int key_len = hermes_b64_decode(result_b64, (size_t)r, out_key, 32);
    if (key_len != 32) return UR_ERROR;

    return UR_OK;
}

/* ── AES-GCM Encrypt / Decrypt ──────────────────────────────────── */

ur_status hermes_encrypt_data(const uint8_t *key,
                              const uint8_t *plaintext, size_t plaintext_len,
                              uint8_t **out_ciphertext, size_t *out_len) {
    char key_b64[64], pt_b64[65536], ct_b64[65536];
    int ct_len = 0;

    hermes_b64_encode(key, 32, key_b64, sizeof(key_b64));
    hermes_b64_encode(plaintext, plaintext_len, pt_b64, sizeof(pt_b64));

    int r = js_crypto_encrypt(key_b64, pt_b64, ct_b64, sizeof(ct_b64), &ct_len);
    if (r <= 0) return UR_ERROR;

    *out_ciphertext = (uint8_t *)malloc((size_t)ct_len + 1);
    if (!*out_ciphertext) return UR_OUT_OF_MEMORY;
    memcpy(*out_ciphertext, ct_b64, (size_t)ct_len);
    (*out_ciphertext)[ct_len] = '\0';
    *out_len = (size_t)ct_len;
    return UR_OK;
}

ur_status hermes_decrypt_data(const uint8_t *key,
                              const uint8_t *ciphertext, size_t ciphertext_len,
                              uint8_t **out_plaintext, size_t *out_len) {
    char key_b64[64], pt_b64[65536];
    int pt_len = 0;

    hermes_b64_encode(key, 32, key_b64, sizeof(key_b64));

    char *ct_copy = (char *)malloc(ciphertext_len + 1);
    if (!ct_copy) return UR_OUT_OF_MEMORY;
    memcpy(ct_copy, ciphertext, ciphertext_len);
    ct_copy[ciphertext_len] = '\0';

    int r = js_crypto_decrypt(key_b64, ct_copy, pt_b64, sizeof(pt_b64), &pt_len);
    free(ct_copy);
    if (r <= 0) return UR_ERROR;

    *out_plaintext = (uint8_t *)malloc((size_t)pt_len + 1);
    if (!*out_plaintext) return UR_OUT_OF_MEMORY;
    memcpy(*out_plaintext, pt_b64, (size_t)pt_len);
    (*out_plaintext)[pt_len] = '\0';
    *out_len = (size_t)pt_len;
    return UR_OK;
}

/* ── HMAC Sign / Verify ─────────────────────────────────────────── */

ur_status hermes_hmac_sign(const uint8_t *key,
                           const uint8_t *msg, size_t msg_len,
                           uint8_t *sig, size_t *sig_len) {
    char key_b64[64], msg_b64[65536], sig_b64[128];
    hermes_b64_encode(key, 32, key_b64, sizeof(key_b64));
    hermes_b64_encode(msg, msg_len, msg_b64, sizeof(msg_b64));

    int r = js_crypto_hmac_sign(key_b64, msg_b64, sig_b64, sizeof(sig_b64));
    if (r <= 0) return UR_ERROR;

    int len = hermes_b64_decode(sig_b64, (size_t)r, sig, 64);
    if (len < 0) return UR_ERROR;
    *sig_len = (size_t)len;
    return UR_OK;
}

bool hermes_hmac_verify(const uint8_t *key,
                        const uint8_t *msg, size_t msg_len,
                        const uint8_t *sig, size_t sig_len) {
    char key_b64[64], msg_b64[65536], sig_b64[128];
    hermes_b64_encode(key, 32, key_b64, sizeof(key_b64));
    hermes_b64_encode(msg, msg_len, msg_b64, sizeof(msg_b64));
    hermes_b64_encode(sig, sig_len, sig_b64, sizeof(sig_b64));

    return js_crypto_hmac_verify(key_b64, msg_b64, sig_b64) == 1;
}

/* ── SHA-256 ────────────────────────────────────────────────────── */

ur_status hermes_sha256(const uint8_t *data, size_t data_len, uint8_t *out_hash) {
    char data_b64[65536], hash_b64[64];
    hermes_b64_encode(data, data_len, data_b64, sizeof(data_b64));

    int r = js_crypto_sha256(data_b64, hash_b64, sizeof(hash_b64));
    if (r <= 0) return UR_ERROR;

    int len = hermes_b64_decode(hash_b64, (size_t)r, out_hash, 64);
    if (len != 32) return UR_ERROR;
    return UR_OK;
}

/* ── OTA Package Verification ───────────────────────────────────── */

static int extract_json_string(const char *json, const char *key,
                               char *out, size_t out_len) {
    const char *key_pos = strstr(json, key);
    if (!key_pos) return -1;
    const char *colon = strchr(key_pos, ':');
    if (!colon) return -1;
    const char *val_start = strchr(colon, '"');
    if (!val_start) return -1;
    val_start++;
    const char *val_end = strchr(val_start, '"');
    if (!val_end) return -1;
    size_t len = (size_t)(val_end - val_start);
    if (len >= out_len) return -1;
    memcpy(out, val_start, len);
    out[len] = '\0';
    return (int)len;
}

static int extract_json_object(const char *json, const char *key,
                                char *out, size_t out_len) {
    const char *key_pos = strstr(json, key);
    if (!key_pos) return -1;
    const char *brace = strchr(key_pos, '{');
    if (!brace) return -1;
    int depth = 1;
    const char *end = brace + 1;
    while (*end && depth > 0) {
        if (*end == '{') depth++;
        if (*end == '}') depth--;
        end++;
    }
    size_t len = (size_t)(end - brace);
    if (len >= out_len) return -1;
    memcpy(out, brace, len);
    out[len] = '\0';
    return (int)len;
}

ur_status hermes_ota_verify_package(const uint8_t *hmac_key,
                                    const char *pkg_json,
                                    bool *out_valid) {
    char metadata[4096], payload_hash[128], signature[256];

    if (extract_json_object(pkg_json, "\"metadata\"", metadata, sizeof(metadata)) < 0) {
        *out_valid = false; return UR_ERROR;
    }
    if (extract_json_string(pkg_json, "\"payload_hash\"", payload_hash, sizeof(payload_hash)) < 0) {
        *out_valid = false; return UR_ERROR;
    }
    if (extract_json_string(pkg_json, "\"signature\"", signature, sizeof(signature)) < 0) {
        *out_valid = false; return UR_ERROR;
    }

    char message[4608];
    snprintf(message, sizeof(message), "%s|%s", metadata, payload_hash);

    /* Decode signature */
    uint8_t sig_bytes[64];
    int sig_dec_len = hermes_b64_decode(signature, strlen(signature), sig_bytes, sizeof(sig_bytes));
    if (sig_dec_len < 0) { *out_valid = false; return UR_ERROR; }

    *out_valid = hermes_hmac_verify(hmac_key,
                                    (const uint8_t *)message, strlen(message),
                                    sig_bytes, (size_t)sig_dec_len);
    return UR_OK;
}

ur_status hermes_ota_decrypt_payload(const uint8_t *enc_key,
                                     const char *pkg_json,
                                     uint8_t **out_payload, size_t *out_len) {
    char encrypted_payload[65536];
    if (extract_json_string(pkg_json, "\"encrypted_payload\"",
                            encrypted_payload, sizeof(encrypted_payload)) < 0)
        return UR_ERROR;

    return hermes_decrypt_data(enc_key,
                               (const uint8_t *)encrypted_payload,
                               strlen(encrypted_payload),
                               out_payload, out_len);
}

/* ── Random ─────────────────────────────────────────────────────── */

ur_status hermes_random_bytes(uint8_t *buf, size_t len) {
    js_random_bytes((char *)buf, (int)len);
    return UR_OK;
}

/* ── Enclave Lifecycle ──────────────────────────────────────────── */

ur_status hermes_enclave_init(const char *jwt_token, const char *uid) {
    if (!jwt_token || !uid) return UR_INVALID_ARGUMENT;

    ur_status s = ur_platform_init();
    if (s != UR_OK) return s;

    s = hermes_parse_jwt(jwt_token,
                         g_session_id, sizeof(g_session_id),
                         g_session_key, sizeof(g_session_key));
    if (s != UR_OK) return s;

    uint8_t salt[32];
    hermes_random_bytes(salt, sizeof(salt));

    s = hermes_derive_key((const uint8_t *)g_session_key, strlen(g_session_key),
                          salt, sizeof(salt),
                          "hermes-event-encryption-v1", g_enc_key);
    if (s != UR_OK) return s;

    s = hermes_derive_key((const uint8_t *)g_session_key, strlen(g_session_key),
                          salt, sizeof(salt),
                          "hermes-sync-hmac-v1", g_hmac_key);
    if (s != UR_OK) return s;

    snprintf(g_uid, sizeof(g_uid), "%s", uid);

    char meta_json[512];
    snprintf(meta_json, sizeof(meta_json),
             "{\"uid\":\"%s\",\"session_id\":\"%s\",\"version\":\"0.1.0\"}",
             uid, g_session_id);
    js_db_put("hermes_db", "hermes_metadata", "enclave_meta",
              meta_json, (int)strlen(meta_json));

    char salt_b64[64];
    hermes_b64_encode(salt, sizeof(salt), salt_b64, sizeof(salt_b64));
    js_db_put("hermes_db", "hermes_metadata", "salt",
              salt_b64, (int)strlen(salt_b64));

    char enc_key_b64[64], hmac_key_b64[64];
    hermes_b64_encode(g_enc_key, 32, enc_key_b64, sizeof(enc_key_b64));
    hermes_b64_encode(g_hmac_key, 32, hmac_key_b64, sizeof(hmac_key_b64));
    js_db_put("hermes_db", "hermes_keys", "enc_key",
              enc_key_b64, (int)strlen(enc_key_b64));
    js_db_put("hermes_db", "hermes_keys", "hmac_key",
              hmac_key_b64, (int)strlen(hmac_key_b64));

    g_initialized = true;
    return UR_OK;
}

/* ── Event CRUD ─────────────────────────────────────────────────── */

ur_status hermes_enclave_save_event(const char *event_json, char **out_stored_json) {
    if (!g_initialized) return UR_ERROR;
    if (!event_json || !out_stored_json) return UR_INVALID_ARGUMENT;

    uint8_t *encrypted = NULL;
    size_t enc_len = 0;
    ur_status s = hermes_encrypt_data(g_enc_key,
                                      (const uint8_t *)event_json,
                                      strlen(event_json),
                                      &encrypted, &enc_len);
    if (s != UR_OK) return s;

    double ts;
    ur_platform_get_time(&ts);
    int64_t event_id = (int64_t)(ts * 1000) * 1000 + (g_event_counter++);

    char stored_json[65536];
    snprintf(stored_json, sizeof(stored_json),
             "{\"event_id\":%lld,\"encrypted\":\"%s\",\"timestamp\":%lld}",
             (long long)event_id, (const char *)encrypted, (long long)(int64_t)ts);

    char key[64];
    snprintf(key, sizeof(key), "%lld", (long long)event_id);
    js_db_put("hermes_db", "hermes_events", key, stored_json, (int)strlen(stored_json));

    *out_stored_json = strdup(stored_json);
    free(encrypted);
    return (*out_stored_json) ? UR_OK : UR_OUT_OF_MEMORY;
}

ur_status hermes_enclave_get_events(char **out_events_json) {
    if (!g_initialized) return UR_ERROR;

    char events_buf[65536];
    int events_len = 0;
    int r = js_db_get_all("hermes_db", "hermes_events", events_buf, sizeof(events_buf), &events_len);
    if (!r || events_len <= 2) {
        *out_events_json = strdup("[]");
        return (*out_events_json) ? UR_OK : UR_OUT_OF_MEMORY;
    }

    char *result = (char *)malloc(65536);
    if (!result) return UR_OUT_OF_MEMORY;
    result[0] = '[';
    size_t pos = 1;

    const char *p = events_buf;
    if (*p == '[') p++;

    while (*p) {
        while (*p && *p != '{') p++;
        if (!*p) break;
        const char *obj_start = p;

        const char *eobj = strchr(p, '}');
        if (!eobj) break;
        eobj++;

        /* Extract event_id */
        const char *id_key = strstr(obj_start, "\"event_id\":");
        int64_t event_id = id_key ? strtoll(id_key + 12, NULL, 10) : 0;

        /* Extract encrypted field */
        const char *enc_key_str = strstr(obj_start, "\"encrypted\":\"");
        if (enc_key_str) {
            const char *enc_start = enc_key_str + 13;
            const char *enc_end = strchr(enc_start, '"');
            if (enc_end) {
                size_t enc_len = (size_t)(enc_end - enc_start);
                uint8_t *enc_data = (uint8_t *)malloc(enc_len + 1);
                if (enc_data) {
                    memcpy(enc_data, enc_start, enc_len);
                    enc_data[enc_len] = '\0';

                    uint8_t *plaintext = NULL;
                    size_t pt_len = 0;
                    ur_status s = hermes_decrypt_data(g_enc_key, enc_data, enc_len,
                                                      &plaintext, &pt_len);
                    free(enc_data);

                    if (s == UR_OK && plaintext && pt_len > 0) {
                        if (pos > 1) result[pos++] = ',';

                        uint8_t decoded[4096];
                        int dec_len = hermes_b64_decode((const char *)plaintext, pt_len,
                                                        decoded, sizeof(decoded));
                        if (dec_len > 0) {
                            decoded[dec_len] = '\0';
                            int added = snprintf(result + pos, 65536 - pos,
                                                "{\"event_id\":%lld,%s",
                                                (long long)event_id, (const char *)decoded + 1);
                            if (added > 0) pos += (size_t)added;
                        }
                    }
                    free(plaintext);
                }
            }
        }

        p = eobj;
    }

    result[pos++] = ']';
    result[pos] = '\0';
    *out_events_json = result;
    return UR_OK;
}

ur_status hermes_enclave_delete_event(int64_t event_id) {
    if (!g_initialized) return UR_ERROR;
    char key[64];
    snprintf(key, sizeof(key), "%lld", (long long)event_id);
    return js_db_delete("hermes_db", "hermes_events", key) ? UR_OK : UR_ERROR;
}

ur_status hermes_enclave_get_event_count(uint32_t *out_count) {
    if (!g_initialized) return UR_ERROR;
    int count = 0;
    js_db_count("hermes_db", "hermes_events", &count);
    *out_count = (uint32_t)count;
    return UR_OK;
}

/* ── OTA Operations ─────────────────────────────────────────────── */

ur_status hermes_enclave_check_ota(const char *pkg_json, char **out_result_json) {
    if (!g_initialized) return UR_ERROR;

    bool valid = false;
    ur_status s = hermes_ota_verify_package(g_hmac_key, pkg_json, &valid);
    if (s != UR_OK || !valid) {
        *out_result_json = strdup("{\"applied\":false,\"reason\":\"signature_invalid\"}");
        return UR_OK;
    }

    uint8_t *payload = NULL;
    size_t payload_len = 0;
    s = hermes_ota_decrypt_payload(g_enc_key, pkg_json, &payload, &payload_len);
    if (s != UR_OK) {
        *out_result_json = strdup("{\"applied\":false,\"reason\":\"decrypt_failed\"}");
        return UR_OK;
    }

    /* Hash check */
    char expected_hash[128];
    if (extract_json_string(pkg_json, "\"payload_hash\"", expected_hash, sizeof(expected_hash)) > 0) {
        uint8_t actual_hash[32];
        hermes_sha256(payload, payload_len, actual_hash);

        char hash_hex[65];
        for (int i = 0; i < 32; i++)
            snprintf(hash_hex + i * 2, 3, "%02x", actual_hash[i]);
        hash_hex[64] = '\0';

        if (strlen(expected_hash) == 64 && strncmp(hash_hex, expected_hash, 64) != 0) {
            free(payload);
            *out_result_json = strdup("{\"applied\":false,\"reason\":\"hash_mismatch\"}");
            return UR_OK;
        }
    }

    js_db_put("hermes_db", "hermes_ota", "current_patch",
              (const char *)payload, (int)payload_len);

    char result[65536];
    char payload_b64[65536];
    hermes_b64_encode(payload, payload_len, payload_b64, sizeof(payload_b64));
    snprintf(result, sizeof(result),
             "{\"applied\":true,\"patch_content_b64\":\"%s\"}", payload_b64);

    *out_result_json = strdup(result);
    free(payload);
    return UR_OK;
}

ur_status hermes_enclave_rollback(const char *segment, char **out_result_json) {
    if (!g_initialized) return UR_ERROR;

    char rollback_key[128];
    snprintf(rollback_key, sizeof(rollback_key), "rollback_%s", segment);

    char prev[65536];
    int prev_len = 0;
    int r = js_db_get("hermes_db", "hermes_ota", rollback_key, prev, sizeof(prev), &prev_len);
    if (!r || prev_len == 0) {
        *out_result_json = strdup("{\"rolled_back\":false,\"reason\":\"no_rollback_state\"}");
        return UR_OK;
    }

    js_db_put("hermes_db", "hermes_ota", "current_patch", prev, prev_len);
    js_db_delete("hermes_db", "hermes_ota", rollback_key);

    char result[256];
    snprintf(result, sizeof(result), "{\"rolled_back\":true,\"segment\":\"%s\"}", segment);
    *out_result_json = strdup(result);
    return UR_OK;
}

ur_status hermes_enclave_get_ota_status(char **out_status_json) {
    if (!g_initialized) return UR_ERROR;

    char patch[65536];
    int patch_len = 0;
    js_db_get("hermes_db", "hermes_ota", "current_patch", patch, sizeof(patch), &patch_len);

    char status[1024];
    snprintf(status, sizeof(status),
             "{\"has_patch\":%s,\"patch_size\":%d}",
             patch_len > 0 ? "true" : "false", patch_len);
    *out_status_json = strdup(status);
    return UR_OK;
}

ur_status hermes_enclave_force_ab(const char *selection) {
    if (!g_initialized) return UR_ERROR;
    char ab_json[64];
    snprintf(ab_json, sizeof(ab_json), "{\"force_ab\":\"%s\"}", selection);
    js_db_put("hermes_db", "hermes_metadata", "ab_selection", ab_json, (int)strlen(ab_json));
    return UR_OK;
}

/* ── Sign Out & Reset ───────────────────────────────────────────── */

ur_status hermes_enclave_sign_out(void) {
    memset(g_session_id, 0, sizeof(g_session_id));
    memset(g_session_key, 0, sizeof(g_session_key));
    memset(g_enc_key, 0, sizeof(g_enc_key));
    memset(g_hmac_key, 0, sizeof(g_hmac_key));
    g_initialized = false;
    return UR_OK;
}

ur_status hermes_enclave_reset(void) {
    g_initialized = false;
    /* IndexedDB doesn't have a bulk delete — clear known keys */
    js_db_delete("hermes_db", "hermes_metadata", "enclave_meta");
    js_db_delete("hermes_db", "hermes_metadata", "salt");
    js_db_delete("hermes_db", "hermes_metadata", "ab_selection");
    js_db_delete("hermes_db", "hermes_keys", "enc_key");
    js_db_delete("hermes_db", "hermes_keys", "hmac_key");
    js_db_delete("hermes_db", "hermes_ota", "current_patch");
    return UR_OK;
}

bool hermes_enclave_is_ready(void) {
    return g_initialized;
}
