/*
 * Hermes URA — WASM/JS Bridge
 *
 * All EM_ASYNC_JS and EM_JS function implementations that bridge
 * between C and JavaScript browser APIs. Shared by both the
 * platform layer and enclave API.
 *
 * Uses Emscripten Asyncify for synchronous-style async calls.
 */

#include <string.h>
#include <emscripten.h>
#include <emscripten/asyncify.h>

#include "wasm_bridge.h"

/* ── IndexedDB ───────────────────────────────────────────────────── */

EM_ASYNC_JS(int, js_db_open, (const char *db_name, int version), {
    return new Promise((resolve) => {
        const name = UTF8ToString(db_name);
        const req = indexedDB.open(name, version);
        req.onsuccess = () => resolve(1);
        req.onerror = () => resolve(0);
        req.onupgradeneeded = (e) => {
            const db = e.target.result;
            const stores = ["hermes_fs", "hermes_events", "hermes_metadata", "hermes_keys", "hermes_ota"];
            for (const s of stores) {
                if (!db.objectStoreNames.contains(s)) {
                    if (s === "hermes_events") {
                        db.createObjectStore(s, { keyPath: "event_id" });
                    } else {
                        db.createObjectStore(s);
                    }
                }
            }
        };
    });
});

EM_ASYNC_JS(int, js_db_put, (const char *db_name, const char *store_name, const char *key, const char *value, int value_len), {
    return new Promise((resolve) => {
        const req = indexedDB.open(UTF8ToString(db_name));
        req.onsuccess = () => {
            const db = req.result;
            const tx = db.transaction(UTF8ToString(store_name), "readwrite");
            const store = tx.objectStore(UTF8ToString(store_name));
            const data = UTF8ToString(value, value_len);
            const putReq = store.put(data, UTF8ToString(key));
            putReq.onsuccess = () => resolve(1);
            putReq.onerror = () => resolve(0);
            tx.oncomplete = () => db.close();
        };
        req.onerror = () => resolve(0);
    });
});

EM_ASYNC_JS(int, js_db_get, (const char *db_name, const char *store_name, const char *key, char *out_buf, int out_buf_len, int *out_len), {
    return new Promise((resolve) => {
        const req = indexedDB.open(UTF8ToString(db_name));
        req.onsuccess = () => {
            const db = req.result;
            const tx = db.transaction(UTF8ToString(store_name), "readonly");
            const store = tx.objectStore(UTF8ToString(store_name));
            const getReq = store.get(UTF8ToString(key));
            getReq.onsuccess = () => {
                const result = getReq.result;
                if (result === undefined) { resolve(0); return; }
                const data = typeof result === "string" ? result : JSON.stringify(result);
                stringToUTF8(data, out_buf, out_buf_len);
                if (out_len) setValue(out_len, data.length, "i32");
                resolve(data.length);
            };
            getReq.onerror = () => resolve(0);
            tx.oncomplete = () => db.close();
        };
        req.onerror = () => resolve(0);
    });
});

EM_ASYNC_JS(int, js_db_get_all, (const char *db_name, const char *store_name, char *out_buf, int out_buf_len, int *out_len), {
    return new Promise((resolve) => {
        const req = indexedDB.open(UTF8ToString(db_name));
        req.onsuccess = () => {
            const db = req.result;
            const tx = db.transaction(UTF8ToString(store_name), "readonly");
            const store = tx.objectStore(UTF8ToString(store_name));
            const getAllReq = store.getAll();
            getAllReq.onsuccess = () => {
                const json = JSON.stringify(getAllReq.result);
                stringToUTF8(json, out_buf, out_buf_len);
                if (out_len) setValue(out_len, json.length, "i32");
                resolve(json.length);
            };
            getAllReq.onerror = () => resolve(0);
            tx.oncomplete = () => db.close();
        };
        req.onerror = () => resolve(0);
    });
});

EM_ASYNC_JS(int, js_db_delete, (const char *db_name, const char *store_name, const char *key), {
    return new Promise((resolve) => {
        const req = indexedDB.open(UTF8ToString(db_name));
        req.onsuccess = () => {
            const db = req.result;
            const tx = db.transaction(UTF8ToString(store_name), "readwrite");
            const store = tx.objectStore(UTF8ToString(store_name));
            const delReq = store.delete(UTF8ToString(key));
            delReq.onsuccess = () => resolve(1);
            delReq.onerror = () => resolve(0);
            tx.oncomplete = () => db.close();
        };
        req.onerror = () => resolve(0);
    });
});

EM_ASYNC_JS(int, js_db_count, (const char *db_name, const char *store_name, int *out_count), {
    return new Promise((resolve) => {
        const req = indexedDB.open(UTF8ToString(db_name));
        req.onsuccess = () => {
            const db = req.result;
            const tx = db.transaction(UTF8ToString(store_name), "readonly");
            const store = tx.objectStore(UTF8ToString(store_name));
            const countReq = store.count();
            countReq.onsuccess = () => {
                if (out_count) setValue(out_count, countReq.result, "i32");
                resolve(countReq.result);
            };
            countReq.onerror = () => resolve(0);
            tx.oncomplete = () => db.close();
        };
        req.onerror = () => resolve(0);
    });
});

EM_ASYNC_JS(int, js_db_keys, (const char *db_name, const char *store_name, char *out_buf, int out_buf_len, int *out_len), {
    return new Promise((resolve) => {
        const req = indexedDB.open(UTF8ToString(db_name));
        req.onsuccess = () => {
            const db = req.result;
            const tx = db.transaction(UTF8ToString(store_name), "readonly");
            const store = tx.objectStore(UTF8ToString(store_name));
            const keysReq = store.getAllKeys();
            keysReq.onsuccess = () => {
                const json = JSON.stringify(keysReq.result);
                stringToUTF8(json, out_buf, out_buf_len);
                if (out_len) setValue(out_len, json.length, "i32");
                resolve(json.length);
            };
            keysReq.onerror = () => resolve(0);
            tx.oncomplete = () => db.close();
        };
        req.onerror = () => resolve(0);
    });
});

/* ── Web Crypto ───────────────────────────────────────────────────── */

EM_ASYNC_JS(int, js_crypto_encrypt, (const char *key_b64, const char *plaintext_b64, char *out_buf, int out_buf_len, int *out_len), {
    return new Promise(async (resolve) => {
        try {
            const keyB64 = UTF8ToString(key_b64);
            const ptB64 = UTF8ToString(plaintext_b64);
            const keyData = Uint8Array.from(atob(keyB64), c => c.charCodeAt(0));
            const ptData = Uint8Array.from(atob(ptB64), c => c.charCodeAt(0));
            const cryptoKey = await crypto.subtle.importKey("raw", keyData, "AES-GCM", false, ["encrypt"]);
            const iv = crypto.getRandomValues(new Uint8Array(12));
            const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, tagLength: 128 }, cryptoKey, ptData);
            const combined = new Uint8Array(iv.length + ct.byteLength);
            combined.set(iv); combined.set(new Uint8Array(ct), iv.length);
            const b64 = btoa(String.fromCharCode(...combined));
            stringToUTF8(b64, out_buf, out_buf_len);
            if (out_len) setValue(out_len, b64.length, "i32");
            resolve(b64.length);
        } catch (e) { resolve(0); }
    });
});

EM_ASYNC_JS(int, js_crypto_decrypt, (const char *key_b64, const char *ciphertext_b64, char *out_buf, int out_buf_len, int *out_len), {
    return new Promise(async (resolve) => {
        try {
            const keyB64 = UTF8ToString(key_b64);
            const ctB64 = UTF8ToString(ciphertext_b64);
            const keyData = Uint8Array.from(atob(keyB64), c => c.charCodeAt(0));
            const combined = Uint8Array.from(atob(ctB64), c => c.charCodeAt(0));
            const iv = combined.slice(0, 12);
            const ct = combined.slice(12);
            const cryptoKey = await crypto.subtle.importKey("raw", keyData, "AES-GCM", false, ["decrypt"]);
            const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv, tagLength: 128 }, cryptoKey, ct);
            const b64 = btoa(String.fromCharCode(...new Uint8Array(pt)));
            stringToUTF8(b64, out_buf, out_buf_len);
            if (out_len) setValue(out_len, b64.length, "i32");
            resolve(b64.length);
        } catch (e) { resolve(0); }
    });
});

EM_ASYNC_JS(int, js_crypto_hkdf_derive, (const char *secret_b64, const char *salt_b64, const char *info_str, char *out_buf, int out_buf_len), {
    return new Promise(async (resolve) => {
        try {
            const secret = Uint8Array.from(atob(UTF8ToString(secret_b64)), c => c.charCodeAt(0));
            const salt = Uint8Array.from(atob(UTF8ToString(salt_b64)), c => c.charCodeAt(0));
            const info = new TextEncoder().encode(UTF8ToString(info_str));
            const keyMat = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
            const derived = await crypto.subtle.deriveKey(
                { name: "HKDF", hash: "SHA-256", salt, info },
                keyMat, { name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]
            );
            const exported = await crypto.subtle.exportKey("raw", derived);
            const b64 = btoa(String.fromCharCode(...new Uint8Array(exported)));
            stringToUTF8(b64, out_buf, out_buf_len);
            resolve(b64.length);
        } catch (e) { resolve(0); }
    });
});

EM_ASYNC_JS(int, js_crypto_hmac_sign, (const char *key_b64, const char *msg_b64, char *out_buf, int out_buf_len), {
    return new Promise(async (resolve) => {
        try {
            const keyData = Uint8Array.from(atob(UTF8ToString(key_b64)), c => c.charCodeAt(0));
            const msgData = Uint8Array.from(atob(UTF8ToString(msg_b64)), c => c.charCodeAt(0));
            const cryptoKey = await crypto.subtle.importKey("raw", keyData, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
            const sig = await crypto.subtle.sign("HMAC", cryptoKey, msgData);
            const b64 = btoa(String.fromCharCode(...new Uint8Array(sig)));
            stringToUTF8(b64, out_buf, out_buf_len);
            resolve(b64.length);
        } catch (e) { resolve(0); }
    });
});

EM_ASYNC_JS(int, js_crypto_hmac_verify, (const char *key_b64, const char *msg_b64, const char *sig_b64), {
    return new Promise(async (resolve) => {
        try {
            const keyData = Uint8Array.from(atob(UTF8ToString(key_b64)), c => c.charCodeAt(0));
            const msgData = Uint8Array.from(atob(UTF8ToString(msg_b64)), c => c.charCodeAt(0));
            const sigData = Uint8Array.from(atob(UTF8ToString(sig_b64)), c => c.charCodeAt(0));
            const cryptoKey = await crypto.subtle.importKey("raw", keyData, { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
            const valid = await crypto.subtle.verify("HMAC", cryptoKey, sigData, msgData);
            resolve(valid ? 1 : 0);
        } catch (e) { resolve(0); }
    });
});

EM_ASYNC_JS(int, js_crypto_sha256, (const char *data_b64, char *out_buf, int out_buf_len), {
    return new Promise(async (resolve) => {
        try {
            const data = Uint8Array.from(atob(UTF8ToString(data_b64)), c => c.charCodeAt(0));
            const hash = await crypto.subtle.digest("SHA-256", data);
            const b64 = btoa(String.fromCharCode(...new Uint8Array(hash)));
            stringToUTF8(b64, out_buf, out_buf_len);
            resolve(b64.length);
        } catch (e) { resolve(0); }
    });
});

EM_JS(void, js_random_bytes, (char *buf, int len), {
    const array = new Uint8Array(len);
    crypto.getRandomValues(array);
    HEAPU8.set(array, buf);
});

/* ── Network (fetch) ─────────────────────────────────────────────── */

EM_ASYNC_JS(int, js_fetch, (const char *method, const char *url, const char *headers, const char *body, int body_len, char *resp_buf, int resp_buf_len, int *out_len), {
    return new Promise(async (resolve) => {
        try {
            const methodStr = UTF8ToString(method);
            const urlStr = UTF8ToString(url);
            let headersObj = { "Content-Type": "application/json" };
            const headersStr = UTF8ToString(headers);
            if (headersStr) {
                try { Object.assign(headersObj, JSON.parse(headersStr)); } catch (e) {}
            }
            const opts = { method: methodStr, headers: headersObj };
            if (body && body_len > 0) opts.body = UTF8ToString(body, body_len);
            const resp = await fetch(urlStr, opts);
            const text = await resp.text();
            const responseJson = JSON.stringify({ status: resp.status, ok: resp.ok, body: text });
            stringToUTF8(responseJson, resp_buf, resp_buf_len);
            if (out_len) setValue(out_len, responseJson.length, "i32");
            resolve(responseJson.length);
        } catch (e) {
            const errJson = JSON.stringify({ status: 0, ok: false, body: "", error: String(e) });
            stringToUTF8(errJson, resp_buf, resp_buf_len);
            if (out_len) setValue(out_len, errJson.length, "i32");
            resolve(0);
        }
    });
});

/* ── Clock ───────────────────────────────────────────────────────── */

EM_JS(double, js_clock_now, (), {
    return Date.now() / 1000.0;
});

/* ── Base64 encoding (pure C, matches standard RFC 4648) ──────────── */

static const char b64_table[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int hermes_b64_encode(const uint8_t *data, size_t len, char *out, size_t out_len) {
    size_t i, j;
    if (len == 0) { out[0] = '\0'; return 0; }
    for (i = 0, j = 0; i + 2 < len; i += 3) {
        if (j + 4 >= out_len) return -1;
        out[j++] = b64_table[(data[i] >> 2) & 0x3F];
        out[j++] = b64_table[((data[i] & 0x03) << 4) | ((data[i+1] >> 4) & 0x0F)];
        out[j++] = b64_table[((data[i+1] & 0x0F) << 2) | ((data[i+2] >> 6) & 0x03)];
        out[j++] = b64_table[data[i+2] & 0x3F];
    }
    if (i < len) {
        if (j + 4 >= out_len) return -1;
        uint32_t val = (uint32_t)data[i] << 16;
        if (i + 1 < len) val |= (uint32_t)data[i+1] << 8;
        out[j++] = b64_table[(val >> 18) & 0x3F];
        out[j++] = b64_table[(val >> 12) & 0x3F];
        out[j++] = (i + 1 < len) ? b64_table[(val >> 6) & 0x3F] : '=';
        out[j++] = (i + 2 < len) ? b64_table[val & 0x3F] : '=';
    }
    out[j] = '\0';
    return (int)j;
}

int hermes_b64_decode(const char *in, size_t in_len, uint8_t *out, size_t out_len) {
    static const int8_t dec_table[256] = {
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
        52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
        -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
        15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
        -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
        41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    };

    size_t i, j;
    for (i = 0, j = 0; i < in_len && in[i] && in[i] != '='; ) {
        if (i + 3 >= in_len && in[i+1] == '=') break;

        int a = (in[i] >= 0 && in[i] < 256) ? dec_table[(uint8_t)in[i++]] : -1;
        int b = (i < in_len && in[i] >= 0 && in[i] < 256) ? dec_table[(uint8_t)in[i++]] : -1;
        int c = (i < in_len && in[i] >= 0 && in[i] < 256) ? dec_table[(uint8_t)in[i++]] : -1;
        int d = (i < in_len && in[i] >= 0 && in[i] < 256) ? dec_table[(uint8_t)in[i++]] : -1;

        if (a < 0) return -1;
        if (j >= out_len) return -1;
        out[j++] = (uint8_t)((a << 2) | (b >= 0 ? (b >> 4) : 0));

        if (b >= 0 && j < out_len)
            out[j++] = (uint8_t)((b << 4) | (c >= 0 ? (c >> 2) : 0));
        else break;

        if (c >= 0 && j < out_len)
            out[j++] = (uint8_t)((c << 6) | (d >= 0 ? d : 0));
        else break;
    }
    return (int)j;
}
