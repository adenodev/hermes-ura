#ifndef HERMES_ENCLAVE_API_H
#define HERMES_ENCLAVE_API_H

#include "uracil/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ── Keychain Management ─────────────────────────────────────────── */

ur_status hermes_parse_jwt(const char *jwt,
                           char *session_id, size_t sid_len,
                           char *session_key, size_t sk_len);

ur_status hermes_derive_key(const uint8_t *secret, size_t secret_len,
                            const uint8_t *salt, size_t salt_len,
                            const char *context,
                            uint8_t *out_key);

/* ── Data Encryption ─────────────────────────────────────────────── */

ur_status hermes_encrypt_data(const uint8_t *key,
                              const uint8_t *plaintext, size_t plaintext_len,
                              uint8_t **out_ciphertext, size_t *out_len);

ur_status hermes_decrypt_data(const uint8_t *key,
                              const uint8_t *ciphertext, size_t ciphertext_len,
                              uint8_t **out_plaintext, size_t *out_len);

/* ── HMAC Signing ────────────────────────────────────────────────── */

ur_status hermes_hmac_sign(const uint8_t *key,
                           const uint8_t *msg, size_t msg_len,
                           uint8_t *sig, size_t *sig_len);

bool hermes_hmac_verify(const uint8_t *key,
                        const uint8_t *msg, size_t msg_len,
                        const uint8_t *sig, size_t sig_len);

/* ── OTA Package Verification ────────────────────────────────────── */

ur_status hermes_ota_verify_package(const uint8_t *hmac_key,
                                    const char *pkg_json,
                                    bool *out_valid);

ur_status hermes_ota_decrypt_payload(const uint8_t *enc_key,
                                     const char *pkg_json,
                                     uint8_t **out_payload, size_t *out_len);

/* ── Hash (SHA-256) ──────────────────────────────────────────────── */

ur_status hermes_sha256(const uint8_t *data, size_t data_len,
                        uint8_t *out_hash);

/* ── Random Bytes ────────────────────────────────────────────────── */

ur_status hermes_random_bytes(uint8_t *buf, size_t len);

/* ── Enclave Lifecycle ───────────────────────────────────────────── */

ur_status hermes_enclave_init(const char *jwt_token, const char *uid);

ur_status hermes_enclave_save_event(const char *event_json, char **out_stored_json);

ur_status hermes_enclave_get_events(char **out_events_json);

ur_status hermes_enclave_delete_event(int64_t event_id);

ur_status hermes_enclave_get_event_count(uint32_t *out_count);

ur_status hermes_enclave_check_ota(const char *pkg_json, char **out_result_json);

ur_status hermes_enclave_rollback(const char *segment, char **out_result_json);

ur_status hermes_enclave_get_ota_status(char **out_status_json);

ur_status hermes_enclave_force_ab(const char *selection);

ur_status hermes_enclave_sign_out(void);

ur_status hermes_enclave_reset(void);

bool hermes_enclave_is_ready(void);

#ifdef __cplusplus
}
#endif

#endif /* HERMES_ENCLAVE_API_H */
