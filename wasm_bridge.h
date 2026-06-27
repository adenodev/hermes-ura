#ifndef HERMES_WASM_BRIDGE_H
#define HERMES_WASM_BRIDGE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ── IndexedDB bridge (async via Asyncify) ──────────────────────── */

int  js_db_open(const char *db_name, int version);
int  js_db_put(const char *db_name, const char *store, const char *key,
               const char *value, int value_len);
int  js_db_get(const char *db_name, const char *store, const char *key,
               char *out_buf, int out_buf_len, int *out_len);
int  js_db_get_all(const char *db_name, const char *store,
                   char *out_buf, int out_buf_len, int *out_len);
int  js_db_delete(const char *db_name, const char *store, const char *key);
int  js_db_count(const char *db_name, const char *store, int *out_count);
int  js_db_keys(const char *db_name, const char *store,
                char *out_buf, int out_buf_len, int *out_len);

/* ── Web Crypto bridge (async via Asyncify) ─────────────────────── */

int  js_crypto_encrypt(const char *key_b64, const char *plaintext_b64,
                       char *out_buf, int out_buf_len, int *out_len);
int  js_crypto_decrypt(const char *key_b64, const char *ciphertext_b64,
                       char *out_buf, int out_buf_len, int *out_len);
int  js_crypto_hkdf_derive(const char *secret_b64, const char *salt_b64,
                           const char *info, char *out_buf, int out_buf_len);
int  js_crypto_hmac_sign(const char *key_b64, const char *msg_b64,
                         char *out_buf, int out_buf_len);
int  js_crypto_hmac_verify(const char *key_b64, const char *msg_b64,
                           const char *sig_b64);
int  js_crypto_sha256(const char *data_b64, char *out_buf, int out_buf_len);
void js_random_bytes(char *buf, int len);

/* ── Network bridge (async via Asyncify) ────────────────────────── */

int  js_fetch(const char *method, const char *url, const char *headers,
              const char *body, int body_len,
              char *resp_buf, int resp_buf_len, int *out_len);

/* ── Clock bridge (sync) ────────────────────────────────────────── */

double js_clock_now(void);

/* ── Base64 helpers ─────────────────────────────────────────────── */

int  hermes_b64_encode(const uint8_t *data, size_t len, char *out, size_t out_len);
int  hermes_b64_decode(const char *in, size_t in_len, uint8_t *out, size_t out_len);

#ifdef __cplusplus
}
#endif

#endif /* HERMES_WASM_BRIDGE_H */
