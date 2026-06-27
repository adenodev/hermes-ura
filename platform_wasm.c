/*
 * Hermes URA — WASM Platform Backend
 *
 * Delegates all platform operations to the shared WASM/JS bridge
 * (wasm_bridge.c). Filesystem → IndexedDB, crypto → Web Crypto,
 * network → fetch().
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <emscripten.h>

#include "uracil/common.h"
#include "uracil/platform.h"
#include "wasm_bridge.h"

/* ── State ───────────────────────────────────────────────────────── */

static bool db_ready = false;

/* ── Lifecycle ───────────────────────────────────────────────────── */

ur_status ur_platform_init(void) {
    int result = js_db_open("hermes_db", 1);
    if (result) {
        db_ready = true;
        return UR_OK;
    }
    return UR_ERROR;
}

void ur_platform_cleanup(void) {
    db_ready = false;
}

/* ── Filesystem (IndexedDB) ──────────────────────────────────────── */

ur_status ur_platform_list_directory(const char *path, FILE *out) {
    if (!db_ready) return UR_IO_ERROR;
    char keys_buf[16384];
    int keys_len = 0;
    int result = js_db_keys("hermes_db", "hermes_fs", keys_buf, sizeof(keys_buf), &keys_len);
    if (!result) return UR_IO_ERROR;
    fprintf(out, "%s", keys_buf);
    return UR_OK;
}

ur_status ur_platform_read_file(const char *path, void **out_data, size_t *out_size) {
    if (!db_ready) return UR_IO_ERROR;
    char buf[65536];
    int len = 0;
    int result = js_db_get("hermes_db", "hermes_fs", path, buf, sizeof(buf), &len);
    if (!result || len == 0) return UR_NOT_FOUND;
    *out_data = malloc((size_t)len + 1);
    if (!*out_data) return UR_OUT_OF_MEMORY;
    memcpy(*out_data, buf, (size_t)len);
    ((char *)*out_data)[len] = '\0';
    *out_size = (size_t)len;
    return UR_OK;
}

ur_status ur_platform_write_file(const char *path, const void *data, size_t size) {
    if (!db_ready) return UR_IO_ERROR;
    int result = js_db_put("hermes_db", "hermes_fs", path, (const char *)data, (int)size);
    return result ? UR_OK : UR_IO_ERROR;
}

ur_status ur_platform_remove_file(const char *path) {
    if (!db_ready) return UR_IO_ERROR;
    int result = js_db_delete("hermes_db", "hermes_fs", path);
    return result ? UR_OK : UR_IO_ERROR;
}

ur_status ur_platform_create_directory(const char *path) {
    (void)path;
    return UR_OK;
}

/* ── Time ────────────────────────────────────────────────────────── */

ur_status ur_platform_get_time(double *out_timestamp) {
    *out_timestamp = js_clock_now();
    return UR_OK;
}

ur_status ur_platform_sleep_ms(uint32_t ms) {
    emscripten_sleep(ms);
    return UR_OK;
}

/* ── Network ─────────────────────────────────────────────────────── */

ur_status ur_platform_network_request(
    const char *method,
    const char *url,
    const char *headers,
    const void *body,
    size_t body_len,
    char *response_buf,
    size_t response_buf_len,
    size_t *out_response_len
) {
    int out_len = 0;
    int result = js_fetch(method, url, headers, (const char *)body, (int)body_len,
                          response_buf, (int)response_buf_len, &out_len);
    if (out_len > 0) {
        *out_response_len = (size_t)out_len;
        return UR_OK;
    }
    *out_response_len = 0;
    return UR_IO_ERROR;
}

/* ── Random ─────────────────────────────────────────────────────── */

ur_status ur_platform_random_bytes(void *buf, size_t len) {
    js_random_bytes((char *)buf, (int)len);
    return UR_OK;
}

/* ── Environment (not supported in browser) ─────────────────────── */

ur_status ur_platform_get_env(const char *name, char *buf, size_t buf_len) {
    (void)name; (void)buf; (void)buf_len;
    return UR_NOT_SUPPORTED;
}

ur_status ur_platform_set_env(const char *name, const char *value) {
    (void)name; (void)value;
    return UR_NOT_SUPPORTED;
}

/* ── Process (not supported in browser) ─────────────────────────── */

ur_status ur_platform_spawn_process(const char *command, char *const argv[], const char *envp[], int *out_pid) {
    (void)command; (void)argv; (void)envp; (void)out_pid;
    return UR_NOT_SUPPORTED;
}

ur_status ur_platform_wait_process(int pid, int *out_status) {
    (void)pid; (void)out_status;
    return UR_NOT_SUPPORTED;
}

ur_status ur_platform_kill_process(int pid, int signal) {
    (void)pid; (void)signal;
    return UR_NOT_SUPPORTED;
}

/* ── Paths ───────────────────────────────────────────────────────── */

ur_status ur_platform_state_dir(char *buffer, size_t buffer_size) {
    snprintf(buffer, buffer_size, "/hermes");
    return UR_OK;
}

ur_status ur_platform_permission_manifest_path(const char *service_name, char *buffer, size_t buffer_size) {
    snprintf(buffer, buffer_size, "/hermes/%s/perms.json", service_name);
    return UR_OK;
}

ur_status ur_platform_ensure_state_dirs(void) {
    return UR_OK;
}

const char *ur_platform_get_temp_dir(void) {
    return "/tmp";
}

const char *ur_platform_get_cwd(void) {
    return "/";
}

ur_status ur_platform_set_cwd(const char *path) {
    (void)path;
    return UR_NOT_SUPPORTED;
}
