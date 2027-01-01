#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include "psa/crypto.h"
#include "hal/random.h"

/* Use the board backend and real LittleFS, replacing only Pico hardware. */
#define _HARDWARE_FLASH_H
#define _HARDWARE_SYNC_H
#define _ADDRESSMAP_H
#define FLASH_SECTOR_SIZE 4096
#define FLASH_PAGE_SIZE 256
static uint32_t flash[1024 * 1024];
#define PICO_FLASH_SIZE_BYTES sizeof(flash)
#define XIP_BASE ((uintptr_t)flash)
const uint8_t __flash_binary_end = 0;
static unsigned mutations;
static uint32_t fail_erase_address;
static bool inject_erase_failure;
static uint32_t save_and_disable_interrupts(void) { return 0; }
static void restore_interrupts(uint32_t flags) { (void)flags; }
static void flash_do_cmd(const uint8_t *cmd, uint8_t *out, size_t length)
{
    assert(length == 4 && cmd[0] == 0x9f);
    out[1] = 1;
    out[3] = 22;
}

static void flash_range_program(uint32_t address, const void *data, size_t length)
{
    ++mutations;
    memcpy((uint8_t *)flash + address, data, length);
}

static void flash_range_erase(uint32_t address, size_t length)
{
    ++mutations;
    if (!inject_erase_failure || address != fail_erase_address)
        memset((uint8_t *)flash + address, 0xff, length);
}

#include "vault_storage_lfs.c"

steadkey_result platform_device_id(uint8_t id[6])
{
    memset(id, 0, 6);
    return STEADKEY_OK;
}

psa_status_t mbedtls_psa_external_get_random(mbedtls_psa_external_random_context_t *context,
    uint8_t *output, size_t size, size_t *actual)
{
    (void)context;
    memset(output, 0x5a, size);
    *actual = size;
    return PSA_SUCCESS;
}

steadkey_result random_bytes_at(void *output, size_t capacity, size_t offset, size_t length)
{
    assert(offset <= capacity && length <= capacity - offset);
    memset((uint8_t *)output + offset, 0x5a, length);
    return STEADKEY_OK;
}

static void empty_file(const char *ns, const char *name)
{
    assert(raw_commit(ns, name, "", 0) == STEADKEY_OK);
}

static void check_separate_directories(const char *path_a, const char *path_b, size_t size)
{
    const vault_item_key key = {0};
    uint8_t data[207] = {1}, copy[207];
    assert(size <= sizeof(data));
    assert(!vault_write_item(path_a, &key, data, size));
    assert(!vault_write_item(path_b, &key, data, size));
    assert(!lfs_unmount(&filesystem));
    assert(!lfs_mount(&filesystem, &geometry));

    lfs_file_t a, b;
    char path[NATIVE_PATH_SIZE];
    snprintf(path, sizeof(path), "/vault/%s", path_a);
    assert(!lfs_file_open(&filesystem, &a, path, LFS_O_RDONLY));
    snprintf(path, sizeof(path), "/vault/%s", path_b);
    assert(!lfs_file_open(&filesystem, &b, path, LFS_O_RDONLY));
    for (unsigned i = 0; i < 2; ++i)
        for (unsigned j = 0; j < 2; ++j) assert(a.m.pair[i] != b.m.pair[j]);
    assert(!lfs_file_close(&filesystem, &a));
    assert(!lfs_file_close(&filesystem, &b));

    size_t n;
    assert(!vault_delete_item(path_a));
    assert(!vault_read_item(path_b, &key, copy, sizeof(copy), &n));
    assert(n == size && !memcmp(data, copy, size));
    assert(!vault_delete_item(path_b));
}

static void check_bucket_reclamation(void)
{
    /* Exercise the smaller geometry without changing the board's flash identity. */
    geometry.block_count = 256;
    assert(!lfs_format(&filesystem, &geometry));
    assert(!lfs_mount(&filesystem, &geometry));
    mounted = true;
    const vault_item_key key = {0};
    const uint8_t value[] = {1, 2, 3};
    const char *groups[] = {"passkey", "totp", "login", "card", "passkeymeta",
        "loginidxweb", "loginidxand", "loginidxios"};
    for (size_t i = 0; i < sizeof(groups)/sizeof(*groups); ++i) {
        for (unsigned j = 0; j < VAULT_NAMESPACE_NATIVE_BUCKETS; ++j) {
            char path[32];
            snprintf(path, sizeof(path), "a/%s/%x%014u", groups[i], j, j);
            assert(!vault_write_item(path, &key, value, sizeof(value)));
            assert(!vault_delete_item(path));
        }
    }
    /* Root, vault, bank, eight namespace directories. No bucket pairs left. */
    assert(lfs_fs_size(&filesystem) == 22);
    assert(!vault_write_item("a/totp/abc", &key, value, sizeof(value)));
    assert(!vault_write_item("a/totp/abd", &key, value, sizeof(value)));
    assert(!vault_delete_item("a/totp/abc"));
    assert(!lfs_mkdir(&filesystem, "/vault/a/totp/b"));
    empty_file("b/login", "cde");
    assert(reclaim_empty_buckets());
    assert(!reclaim_empty_buckets());
    struct lfs_info info;
    assert(lfs_stat(&filesystem, "/vault/a/totp/b", &info) == LFS_ERR_NOENT);
    assert(lfs_stat(&filesystem, "/vault/b/login/c", &info) == LFS_ERR_NOENT);
    uint8_t copy[sizeof(value)];
    size_t size;
    assert(!vault_read_item("a/totp/abd", &key, copy, sizeof(copy), &size));
    assert(size == sizeof(value) && !memcmp(copy, value, size));
    /* Simulate pre-upgrade buckets and force the ordinary write path to
     * reclaim them. Fill directly so the fixture cannot trigger recovery. */
    for (unsigned j = 0; j < 4; ++j) {
        char path[NATIVE_PATH_SIZE];
        bucket_path("b/login", j, path);
        assert(!lfs_mkdir(&filesystem, path));
    }
    uint8_t filler[1024] = {1};
    char name[16];
    for (unsigned i = 0; ; ++i) {
        assert(i < 256);
        snprintf(name, sizeof(name), "fill%u", i);
        steadkey_result rc = commit_file("piv", name, filler, sizeof(filler));
        if (rc == STEADKEY_ERR_NO_SPACE) break;
        assert(rc == STEADKEY_OK);
    }
    assert(!raw_commit("piv", name, filler, sizeof(filler)));
    assert(lfs_stat(&filesystem, "/vault/b/login/0", &info) == LFS_ERR_NOENT);
    assert(!vault_read_item("a/totp/abd", &key, copy, sizeof(copy), &size));
    assert(size == sizeof(value) && !memcmp(copy, value, size));
    assert(!lfs_unmount(&filesystem));
    mounted = false;
}

static void check_inline_out_of_space(void)
{
    const vault_item_key key = {0};
    uint8_t reserve[24 * 1024] = {1}, state[207] = {2}, readback[207];
    assert(!vault_write_item("state/reserve.tmp", &key, reserve, sizeof(reserve)));
    assert(!raw_commit("state", "pin_key_a", "x", 1));
    /* Exhaust free blocks with a mix of full-block and single-block files. */
    uint8_t filler[4096] = {3};
    unsigned count = 0;
    for (size_t chunk = sizeof(filler); chunk >= 1024; chunk /= 2) {
        for (;;) {
            char path[32];
            snprintf(path, sizeof(path), "piv/fill%u", count);
            const steadkey_result rc = vault_write_item(path, &key, filler, chunk);
            if (rc == STEADKEY_ERR_NO_SPACE) break;
            assert(rc == STEADKEY_OK);
            ++count;
        }
    }
    /* Grow state/ with small inline entries until writing the 235-byte inline
     * state/pin_key_a passes open/write and hits LFS_ERR_NOSPC in lfs_file_close(). */
    unsigned pads = 0;
    for (;;) {
        steadkey_result rc = vault_write_item("state/pin_key_a", &key, state, sizeof(state));
        if (rc == STEADKEY_ERR_NO_SPACE) break;
        assert(rc == STEADKEY_OK);
        assert(!raw_commit("state", "pin_key_a", "x", 1));
        assert(pads < 128);
        char path[32];
        snprintf(path, sizeof(path), "state/pad%u", pads);
        rc = vault_write_item(path, &key, state, 16);
        if (rc == STEADKEY_ERR_NO_SPACE) break;
        assert(rc == STEADKEY_OK);
        ++pads;
    }
    uint8_t sealed_probe[sizeof(state) + SEAL_OVERHEAD] = {2};
    lfs_file_t probe;
    assert(lfs_file_open(&filesystem, &probe, "/vault/state/pin_key_a",
        LFS_O_WRONLY | LFS_O_CREAT | LFS_O_TRUNC) == 0);
    assert(lfs_file_write(&filesystem, &probe, sealed_probe, sizeof(sealed_probe)) ==
        (lfs_ssize_t)sizeof(sealed_probe));
    assert(lfs_file_close(&filesystem, &probe) == LFS_ERR_NOSPC);
    assert(vault_write_item("state/pin_key_a", &key, state, sizeof(state)) == STEADKEY_ERR_NO_SPACE);
    /* Deleting the reserve frees blocks so the inline write succeeds on retry. */
    assert(!vault_delete_item("state/reserve.tmp"));
    state[0] = 0x7a;
    assert(!vault_write_item("state/pin_key_a", &key, state, sizeof(state)));
    size_t n;
    assert(!vault_read_item("state/pin_key_a", &key, readback, sizeof(readback), &n));
    assert(n == sizeof(state) && !memcmp(state, readback, sizeof(state)));
    for (unsigned i = 0; i < count; ++i) {
        char path[32];
        snprintf(path, sizeof(path), "piv/fill%u", i);
        assert(!vault_delete_item(path));
    }
    assert(!vault_delete_namespace("piv"));
    for (unsigned i = 0; i < pads; ++i) {
        char path[32];
        snprintf(path, sizeof(path), "state/pad%u", i);
        assert(!vault_delete_item(path));
    }
    assert(!vault_delete_item("state/pin_key_a"));
}

int main(void)
{
    assert(steadkey_crypto_init() == STEADKEY_OK);
    check_bucket_reclamation();
    memset(flash, 0xff, sizeof(flash));
    geometry.block_count = block_count;
    assert(lfs_format(&filesystem, &geometry) == 0);
    assert(lfs_mount(&filesystem, &geometry) == 0);
    mounted = true;

    const vault_item_key key = {0};
    uint8_t data[VAULT_BOOT_ROOT_FRAME_SIZE];
    size_t n;
    uint32_t count;
    vault_namespace_cursor cursor = {0};
    vault_item_filename item;
    struct lfs_info info;

    empty_file("state", "rootbind");
    empty_file("a/totp", "account");
    empty_file("piv", "uncommitted-long-filename");
    empty_file("piv", "first");
    empty_file("piv", "second");
    const unsigned before = mutations;
    assert(vault_read_boot_frame(data, sizeof(data)) == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND);
    assert(vault_read_item_proof("a/totp/account", &key, data, 16, 32) == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND);
    assert(vault_item_exists("piv/first") == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND);
    assert(vault_read_item("piv/first", &key, data, sizeof(data), &n) == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND && !n);
    assert(vault_list_namespace("piv", &cursor, &item, 1, &n) == STEADKEY_CURSOR_END && !n);
    assert(vault_count_namespace("piv", &count) == STEADKEY_OK && !count);
    assert(vault_check_namespace_sizes("piv", 32) == STEADKEY_OK);
    assert(mutations == before);

    const uint8_t value[] = {1, 2, 3};
    assert(vault_write_item("piv/second", &key, value, sizeof(value)) == STEADKEY_OK);
    assert(vault_read_item("piv/second", &key, data, sizeof(data), &n) == STEADKEY_OK);
    assert(n == sizeof(value) && !memcmp(data, value, n));
    /* Opening once must not weaken size validation or disclose unauthenticated sizes. */
    const vault_item_key wrong_key = {.bytes = {1}};
    assert(vault_read_item_limited("piv/second", &key, NULL, 0, sizeof(value), &n) == STEADKEY_OK);
    assert(n == sizeof(value));
    assert(vault_read_item_limited("piv/second", &key, NULL, 0, sizeof(value)-1, &n) == STEADKEY_ERR_RECORD_FORMAT_INVALID && !n);
    assert(vault_read_item_limited("piv/second", &wrong_key, NULL, 0, sizeof(value), &n) == STEADKEY_ERR_VAULT_RECORD_AUTHENTICATION_FAILED && !n);
    data[0] = 0x9a;
    assert(vault_read_item_limited("piv/second", &key, data, 1, sizeof(value), &n) == STEADKEY_ERR_BUFFER_TOO_SMALL);
    assert(n == sizeof(value) && data[0] == 0x9a);
    assert(vault_read_item_limited("piv/second", &wrong_key, data, 1, sizeof(value), &n) == STEADKEY_ERR_VAULT_RECORD_AUTHENTICATION_FAILED);
    assert(!n && data[0] == 0x9a);
    uint8_t *owned = NULL;
    assert(vault_load_item("piv/second", &key, sizeof(value), &owned, &n) == STEADKEY_OK);
    assert(n == sizeof(value) && !memcmp(owned, value, n));
    mbedtls_platform_zeroize(owned, n); free(owned);
    assert(vault_load_item("piv/second", &wrong_key, sizeof(value), &owned, &n) == STEADKEY_ERR_VAULT_RECORD_AUTHENTICATION_FAILED);
    assert(!n && !owned);
    assert(vault_count_namespace("piv", &count) == STEADKEY_OK && count == 1);
    cursor = (vault_namespace_cursor){0};
    assert(vault_list_namespace("piv", &cursor, &item, 1, &n) == STEADKEY_OK && n == 1);
    assert(!strcmp(item.text, "second"));
    assert(vault_delete_namespace("piv") == STEADKEY_ERR_NAMESPACE_NOT_EMPTY);
    assert(lfs_stat(&filesystem, "/vault/piv/first", &info) == 0 && info.size == 0);
    assert(vault_delete_item("piv/second") == STEADKEY_OK);

    assert(raw_commit("piv", "short", value, sizeof(value)) == STEADKEY_OK);
    assert(vault_item_exists("piv/short") == STEADKEY_OK);
    assert(vault_read_item("piv/short", &key, data, sizeof(data), &n) == STEADKEY_ERR_VAULT_ENVELOPE_FORMAT_INVALID);
    assert(vault_check_namespace_sizes("piv", 32) == STEADKEY_ERR_VAULT_ENVELOPE_FORMAT_INVALID);
    assert(vault_delete_namespace("piv") == STEADKEY_ERR_NAMESPACE_NOT_EMPTY);
    assert(vault_delete_item("piv/short") == STEADKEY_OK);
    assert(lfs_mkdir(&filesystem, "/vault/piv/subdir") == 0);
    assert(vault_item_exists("piv/subdir") == STEADKEY_ERR_VAULT_NATIVE_OBJECT_TYPE_MISMATCH);
    assert(vault_read_item("piv/subdir", &key, data, sizeof(data), &n) == STEADKEY_ERR_VAULT_NATIVE_OBJECT_TYPE_MISMATCH && !n);
    assert(vault_count_namespace("piv", &count) == STEADKEY_ERR_VAULT_NATIVE_OBJECT_TYPE_MISMATCH);
    assert(vault_delete_namespace("piv") == STEADKEY_ERR_NAMESPACE_NOT_EMPTY);
    assert(lfs_remove(&filesystem, "/vault/piv/subdir") == 0);

    assert(vault_delete_item("piv/first") == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND);
    assert(lfs_stat(&filesystem, "/vault/piv/first", &info) == LFS_ERR_NOENT);
    assert(vault_delete_namespace("piv") == STEADKEY_OK);
    assert(vault_delete_namespace("state") == STEADKEY_OK);
    assert(lfs_stat(&filesystem, "/vault/state", &info) == LFS_ERR_NOENT);
    check_separate_directories("state/pin_key_a", "state_b/pin_key_b", 207);
    check_separate_directories("state/oath_key_a", "state_b/oath_key_b", 146);
    /* Physical sharding must be invisible to logical paths, including both banks. */
    const vault_item_key new_key = {.bytes = {9}};
    uint32_t bucket_mask = 0;
    for (unsigned i = 0; i < 100; ++i) {
        char name[16], from[32], to[32], native[NATIVE_PATH_SIZE], flat[NATIVE_PATH_SIZE];
        snprintf(name, sizeof(name), "%x%014u", i % VAULT_NAMESPACE_NATIVE_BUCKETS, i);
        snprintf(from, sizeof(from), "a/totp/%s", name);
        snprintf(to, sizeof(to), "b/totp/%s", name);
        unsigned bucket;
        assert(bucket_number(name, &bucket) == STEADKEY_OK);
        bucket_mask |= 1u << bucket;
        assert(vault_write_item(from, &key, value, sizeof(value)) == STEADKEY_OK);
        assert(native_path("a/totp", name, native) == STEADKEY_OK);
        snprintf(flat, sizeof(flat), "/vault/%s", from);
        assert(lfs_stat(&filesystem, flat, &info) == LFS_ERR_NOENT);
        assert(lfs_stat(&filesystem, native, &info) == 0 && info.type == LFS_TYPE_REG);
        assert(vault_read_item(from, &key, data, sizeof(data), &n) == STEADKEY_OK);
        assert(n == sizeof(value) && !memcmp(data, value, n));
        assert(vault_write_item(to, &new_key, data, n) == STEADKEY_OK);
        assert(vault_read_item(to, &new_key, data, sizeof(data), &n) == STEADKEY_OK && n == sizeof(value));
        assert(vault_delete_item(from) == STEADKEY_OK);
    }
    assert(bucket_mask == (1u << VAULT_NAMESPACE_NATIVE_BUCKETS) - 1);
    assert(vault_count_namespace("b/totp", &count) == STEADKEY_OK && count == 100);
    vault_namespace_cursor all_buckets = {0};
    bool seen[100] = {0};
    unsigned listed = 0, previous_bucket = 0;
    for (;;) {
        vault_item_filename page[5];
        const steadkey_result rc = vault_list_namespace("b/totp", &all_buckets, page, 5, &n);
        if (rc == STEADKEY_CURSOR_END) break;
        assert(rc == STEADKEY_OK && n && n <= 5);
        for (size_t j = 0; j < n; ++j) {
            unsigned id = (unsigned)strtoul(page[j].text + 1, NULL, 10), bucket;
            assert(id < 100 && !seen[id] && bucket_number(page[j].text, &bucket) == STEADKEY_OK);
            assert(bucket == id % VAULT_NAMESPACE_NATIVE_BUCKETS && bucket >= previous_bucket);
            previous_bucket = bucket;
            seen[id] = true;
            ++listed;
        }
    }
    assert(listed == 100);
    assert(vault_delete_namespace("b/totp") == STEADKEY_ERR_NAMESPACE_NOT_EMPTY);
    assert(vault_delete_namespace("a/totp") == STEADKEY_OK);
    for (unsigned i = 0; i < 100; ++i) {
        char to[32];
        snprintf(to, sizeof(to), "b/totp/%x%014u", i % VAULT_NAMESPACE_NATIVE_BUCKETS, i);
        assert(vault_delete_item(to) == STEADKEY_OK);
    }
    assert(vault_delete_namespace("b/totp") == STEADKEY_OK);

    /* Multiple metadata pairs, including an uncommitted entry. */
    for (unsigned i = 0; i < 256; i++) {
        char name[16];
        snprintf(name, sizeof(name), "account%08u", i);
        assert(raw_commit("b/totp", name, value, sizeof(value)) == STEADKEY_OK);
    }
    empty_file("b/totp", "account00000997"); /* Uncommitted entry must remain invisible. */
    /* Prefix and suffix filtering over multiple metadata pairs and bounded
     * batches. A changed filter or mutation must invalidate prefetched names. */
    vault_namespace_cursor filtered = {0};
    vault_item_filename batch[5];
    unsigned matched = 0;
    for (;;) {
        const steadkey_result rc = vault_list_namespace_filtered("b/totp", "account00000", "7",
            &filtered, batch, 5, &n);
        if (rc == STEADKEY_CURSOR_END) break;
        assert(rc == STEADKEY_OK && n && n <= 5);
        for (size_t i = 0; i < n; ++i) {
            char expected[16];
            snprintf(expected, sizeof(expected), "account%08u", 7 + matched++ * 10);
            assert(!strcmp(batch[i].text, expected));
        }
        assert(vault_list_namespace_filtered("b/totp", "account00000", "8", &filtered,
            batch, 5, &n) == STEADKEY_ERR_STALE_CURSOR);
    }
    assert(matched == 25 && (filtered.native_bucket || filtered.native_position));
    filtered = (vault_namespace_cursor){0};
    assert(vault_list_namespace_filtered("b/totp", "missing", NULL, &filtered,
        batch, 5, &n) == STEADKEY_CURSOR_END && !n);
    filtered = (vault_namespace_cursor){0};
    matched = 0;
    for (;;) {
        const steadkey_result rc = vault_list_namespace_filtered("b/totp", "account000001", NULL,
            &filtered, batch, 5, &n);
        if (rc == STEADKEY_CURSOR_END) break;
        assert(rc == STEADKEY_OK && n && n <= 5);
        for (size_t i = 0; i < n; ++i) {
            char expected[16];
            snprintf(expected, sizeof(expected), "account%08u", 100 + matched++);
            assert(!strcmp(batch[i].text, expected));
        }
    }
    assert(matched == 100);
    filtered = (vault_namespace_cursor){0};
    assert(vault_list_namespace_filtered("b/totp", NULL, "7", &filtered, batch, 5, &n) == STEADKEY_OK);
    assert(vault_write_item("b/totp/account00000999", &key, value, sizeof(value)) == STEADKEY_OK);
    assert(vault_list_namespace_filtered("b/totp", NULL, "7", &filtered,
        batch, 5, &n) == STEADKEY_ERR_STALE_CURSOR);
    assert(vault_list_namespace_filtered("b/totp", "a/", NULL, &(vault_namespace_cursor){0},
        batch, 5, &n) == STEADKEY_ERR_INVALID_ARGUMENT);
    for (unsigned i = 0; i < 256; ++i) {
        char path[24];
        snprintf(path, sizeof(path), "b/totp/account%08u", i);
        assert(vault_delete_item(path) == STEADKEY_OK);
    }
    assert(vault_delete_item("b/totp/account00000999") == STEADKEY_OK);
    assert(vault_delete_namespace("b/totp") == STEADKEY_OK);
    /* More than one 4 KiB metadata pair, with the directory open during removal. */
    for (unsigned i = 0; i < 256; ++i) {
        char name[16];
        snprintf(name, sizeof(name), "account%08u", i);
        empty_file("a/totp", name);
    }
    assert(vault_delete_namespace("a/totp") == STEADKEY_OK);
    assert(lfs_stat(&filesystem, "/vault/a/totp", &info) == LFS_ERR_NOENT);
    check_inline_out_of_space();
    assert(raw_commit("unknown/nested", "not_in_schema", value, sizeof(value)) == STEADKEY_OK);
    assert(vault_write_item("piv/old", &key, value, sizeof(value)) == STEADKEY_OK);
    cursor = (vault_namespace_cursor){0};
    assert(vault_list_namespace("piv", &cursor, &item, 1, &n) == STEADKEY_OK && n == 1);
    /* Model residue not reachable from the directory, and a neighbor sentinel. */
    ((uint8_t *)flash)[VAULT_FLASH_OFFSET - 1] = 0x12;
    fail_erase_address = VAULT_FLASH_OFFSET + (block_count - 2) * FLASH_SECTOR_SIZE;
    ((uint8_t *)flash)[fail_erase_address] = 0x34;
    ((uint8_t *)flash)[FLASH_LAYOUT_BYTES - 1] = 0x56;
    inject_erase_failure = true;
    assert(vault_erase_all() == STEADKEY_ERR_IO_FAILURE);
    assert(vault_item_exists("piv/old") == STEADKEY_ERR_IO_FAILURE && !mounted);
    assert(vault_write_item("piv/new", &key, value, sizeof(value)) == STEADKEY_ERR_IO_FAILURE);
    inject_erase_failure = false;
    assert(vault_erase_all() == STEADKEY_OK && !mounted && blank_partition());
    assert(((const uint8_t *)flash)[VAULT_FLASH_OFFSET - 1] == 0x12);
    assert(vault_list_namespace("piv", &cursor, &item, 1, &n) == STEADKEY_ERR_STALE_CURSOR);
    assert(vault_item_exists("piv/old") == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND);
    /* An unreadable nonblank partition is not an authorization to erase. */
    ((uint8_t *)flash)[FLASH_LAYOUT_BYTES - 1] = 0x78;
    const unsigned before_corrupt_read = mutations;
    assert(vault_item_exists("piv/old") == STEADKEY_ERR_DATA_CORRUPT);
    assert(vault_write_item("piv/noautoerase", &key, value, sizeof(value)) == STEADKEY_ERR_DATA_CORRUPT);
    assert(mutations == before_corrupt_read && ((const uint8_t *)flash)[FLASH_LAYOUT_BYTES - 1] == 0x78);
    assert(vault_erase_all() == STEADKEY_OK && blank_partition());
    assert(vault_write_item("piv/new", &key, value, sizeof(value)) == STEADKEY_OK);
    assert(vault_read_item("piv/new", &key, data, sizeof(data), &n) == STEADKEY_OK && n == sizeof(value));
    assert(lfs_unmount(&filesystem) == 0);
    puts("rp2350_storage_test: all assertions passed.");
    return 0;
}
