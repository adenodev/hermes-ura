cmake_minimum_required(VERSION 3.20)

project(hermes_ura VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(CMAKE_C_COMPILER emcc)
set(CMAKE_CXX_COMPILER em++)

# Include paths
# CMAKE_SOURCE_DIR = hermes/ura/
# Uracil headers: hermes/ura/../../uracil/include = /mnt/.../uracil/include
include_directories(${CMAKE_SOURCE_DIR}/../../uracil/include)
include_directories(${CMAKE_SOURCE_DIR})

# ── WASM Flags ──────────────────────────────────────────────────────

set(HERMES_C_FLAGS
    -O2
    -sWASM=1
    -sASYNCIFY=1
    -sASYNCIFY_STACK_SIZE=65536
    -sEXPORTED_RUNTIME_METHODS='["ccall","cwrap","HEAPU8","HEAP32","stringToUTF8","UTF8ToString","addFunction"]'
    -sEXPORTED_FUNCTIONS='["_malloc","_free","_ur_runtime_init","_ur_runtime_cleanup","_hermes_enclave_init","_hermes_enclave_is_ready","_hermes_enclave_save_event","_hermes_enclave_get_events","_hermes_enclave_delete_event","_hermes_enclave_get_event_count","_hermes_enclave_check_ota","_hermes_enclave_rollback","_hermes_enclave_get_ota_status","_hermes_enclave_force_ab","_hermes_enclave_sign_out","_hermes_enclave_reset","_hermes_parse_jwt","_hermes_derive_key","_hermes_encrypt_data","_hermes_decrypt_data","_hermes_hmac_sign","_hermes_hmac_verify","_hermes_sha256","_hermes_random_bytes","_hermes_ota_verify_package","_hermes_ota_decrypt_payload"]'
    -sMODULARIZE=1
    -sEXPORT_NAME="HermesUraModule"
    -sENVIRONMENT=web,worker
    -sALLOW_MEMORY_GROWTH=1
    -sINITIAL_MEMORY=64MB
    -sMAXIMUM_MEMORY=256MB
    -sSTACK_SIZE=2MB
    -sASSERTIONS=0
    -Wall
    -Wextra
)

# ── Sources ─────────────────────────────────────────────────────────

# Uracil kernel sources (relative to CMAKE_SOURCE_DIR which is hermes/ura/)
set(URACIL_KERNEL_SOURCES
    ${CMAKE_SOURCE_DIR}/../../uracil/kernel/bundle.c
    ${CMAKE_SOURCE_DIR}/../../uracil/kernel/campaign.c
    ${CMAKE_SOURCE_DIR}/../../uracil/kernel/json.c
    ${CMAKE_SOURCE_DIR}/../../uracil/kernel/loader.c
    ${CMAKE_SOURCE_DIR}/../../uracil/kernel/permissions.c
    ${CMAKE_SOURCE_DIR}/../../uracil/kernel/process.c
    ${CMAKE_SOURCE_DIR}/../../uracil/kernel/runtime.c
)

# Hermes sources (in CMAKE_SOURCE_DIR = hermes/ura/)
set(HERMES_SOURCES
    ${CMAKE_SOURCE_DIR}/platform_wasm.c
    ${CMAKE_SOURCE_DIR}/wasm_bridge.c
    ${CMAKE_SOURCE_DIR}/enclave_api.c
)

set(HERMES_URA_SOURCES
    ${URACIL_KERNEL_SOURCES}
    ${HERMES_SOURCES}
)

# ── Build target ────────────────────────────────────────────────────

add_library(hermes_ura STATIC ${HERMES_URA_SOURCES})
target_compile_options(hermes_ura PRIVATE ${HERMES_C_FLAGS})

# Main WASM module
add_custom_target(hermes_ura_wasm ALL
    COMMAND ${CMAKE_C_COMPILER} ${HERMES_C_FLAGS}
        -I${CMAKE_SOURCE_DIR}/../../uracil/include
        -I${CMAKE_SOURCE_DIR}
        ${HERMES_URA_SOURCES}
        -o ${CMAKE_BINARY_DIR}/hermes_ura.js
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    COMMENT "Building Hermes URA WASM module"
)
