#include "record/steadkey_record_namespace.h"
#include "hal/crypto.h"
#include <stdio.h>
#include <string.h>

enum {
    NATIVE_PATH_SIZE = sizeof(STEADKEY_RECORD_VAULT_DIR "/") + VAULT_ITEM_NAME_BYTES + 3 + LFS_NAME_MAX
};
static lfs_t filesystem;
static bool mounted, erase_incomplete;

static int sync_flash(const struct lfs_config *config) { (void)config; return 0; }

static struct lfs_config geometry = {
    .read = read_flash, .prog = program_flash, .erase = erase_flash, .sync = sync_flash,
    .read_size = FLASH_READ_SIZE, .prog_size = FLASH_PAGE_SIZE, .block_size = FLASH_SECTOR_SIZE,
    .block_cycles = 250, .cache_size = 1024,
    .lookahead_size = 96
};

static steadkey_result lfs_result(int rc)
{
    switch (rc) {
        case 0: return STEADKEY_OK;
        case LFS_ERR_NOENT: return STEADKEY_ERR_VAULT_ITEM_NOT_FOUND;
        case LFS_ERR_NOSPC: return STEADKEY_ERR_NO_SPACE;
        case LFS_ERR_NOMEM: return STEADKEY_ERR_NO_MEMORY;
        case LFS_ERR_INVAL: case LFS_ERR_NAMETOOLONG: return STEADKEY_ERR_INVALID_ARGUMENT;
        case LFS_ERR_CORRUPT: return STEADKEY_ERR_DATA_CORRUPT;
        case LFS_ERR_ISDIR: case LFS_ERR_NOTDIR: return STEADKEY_ERR_VAULT_NATIVE_OBJECT_TYPE_MISMATCH;
        case LFS_ERR_FBIG: return STEADKEY_ERR_VAULT_RECORD_TOO_LARGE;
        case LFS_ERR_NOTEMPTY: return STEADKEY_ERR_NAMESPACE_NOT_EMPTY;
        case LFS_ERR_IO: return STEADKEY_ERR_IO_FAILURE;
        default: return STEADKEY_ERR_VAULT_BACKEND_OPERATION_FAILED;
    }
}

static steadkey_result raw_prepare(bool writing)
{
    if (erase_incomplete) return STEADKEY_ERR_IO_FAILURE;
    if (mounted) return STEADKEY_OK;
    steadkey_result result = prepare_flash();
    if (result != STEADKEY_OK) return result;
    int rc = lfs_mount(&filesystem, &geometry);
    if (rc == LFS_ERR_CORRUPT && blank_partition()) {
        if (!writing) return STEADKEY_ERR_VAULT_ITEM_NOT_FOUND;
        geometry.block_count = block_count;
        rc = lfs_format(&filesystem, &geometry);
        geometry.block_count = 0;
        if (!rc) rc = lfs_mount(&filesystem, &geometry);
    }
    if (rc) return lfs_result(rc);
    struct lfs_fsinfo info;
    rc = lfs_fs_stat(&filesystem, &info);
    if (rc || info.block_count != block_count) {
        lfs_unmount(&filesystem);
        return rc ? lfs_result(rc) : STEADKEY_ERR_VAULT_BACKEND_LAYOUT_UNUSABLE;
    }
    mounted = true;
    return STEADKEY_OK;
}

/* Only banked, potentially numerous record namespaces are sharded.
 * The logical namespace/name and all authenticated paths stay unchanged. */
static bool bucketed(const char *ns)
{
    return (ns[0] == 'a' || ns[0] == 'b') && ns[1] == '/' &&
        strcmp(ns + 2, STEADKEY_RECORD_NS_SHORTCUT) != 0;
}

static steadkey_result bucket_number(const char *name, unsigned *bucket)
{
    uint8_t hash[32];
    steadkey_result rc = steadkey_sha256((const uint8_t *)name, strlen(name), hash);
    if (rc != STEADKEY_OK) return rc;
    const uint32_t value = (uint32_t)hash[0] << 24 | (uint32_t)hash[1] << 16 |
                           (uint32_t)hash[2] << 8 | hash[3];
    *bucket = value % VAULT_NAMESPACE_NATIVE_BUCKETS;
    return STEADKEY_OK;
}

static void bucket_path(const char *ns, unsigned bucket, char path[NATIVE_PATH_SIZE])
{
    snprintf(path, NATIVE_PATH_SIZE, STEADKEY_RECORD_VAULT_DIR "/%s/%u", ns, bucket);
}

static steadkey_result native_path(const char *ns, const char *name, char path[NATIVE_PATH_SIZE])
{
    if (name && bucketed(ns)) {
        unsigned bucket;
        steadkey_result rc = bucket_number(name, &bucket);
        if (rc != STEADKEY_OK) return rc;
        snprintf(path, NATIVE_PATH_SIZE, STEADKEY_RECORD_VAULT_DIR "/%s/%u/%s", ns, bucket, name);
    } else {
        snprintf(path, NATIVE_PATH_SIZE, STEADKEY_RECORD_VAULT_DIR "/%s%s%s", ns, name ? "/" : "", name ? name : "");
    }
    return STEADKEY_OK;
}

static int ensure_parents(char *path)
{
    for (char *part = path + 1; *part; ++part) {
        if (*part != '/') continue;
        *part = 0;
        int rc = lfs_mkdir(&filesystem, path);
        if (rc == LFS_ERR_EXIST) {
            struct lfs_info info;
            rc = lfs_stat(&filesystem, path, &info);
            if (!rc && info.type != LFS_TYPE_DIR) rc = LFS_ERR_NOTDIR;
        }
        *part = '/';
        if (rc) return rc;
    }
    return 0;
}

/* LittleFS can publish a new name before committing the first contents.
 * Every Vault frame, including boot state, is nonempty. */
static bool uncommitted_file(const struct lfs_info *info)
{
    return info->type == LFS_TYPE_REG && info->size == 0;
}

/* Open an existing regular file once; the native handle carries its size.
 * Zero-byte placeholders are invisible until the first content commit. */
static steadkey_result raw_open_read(const char *ns, const char *name, lfs_file_t *file, size_t *size)
{
    char path[NATIVE_PATH_SIZE];
    steadkey_result mapped = native_path(ns, name, path);
    if (mapped != STEADKEY_OK) return mapped;
    int rc = lfs_file_open(&filesystem, file, path, LFS_O_RDONLY);
    if (rc) return lfs_result(rc);
    const lfs_soff_t length = lfs_file_size(&filesystem, file);
    if (length <= 0) {
        (void)lfs_file_close(&filesystem, file);
        return length == 0 ? STEADKEY_ERR_VAULT_ITEM_NOT_FOUND : lfs_result(length);
    }
    *size = (size_t)length;
    return STEADKEY_OK;
}

static steadkey_result raw_read_close(lfs_file_t *file, void *out, size_t size)
{
    const lfs_ssize_t actual = lfs_file_read(&filesystem, file, out, size);
    const int rc = lfs_file_close(&filesystem, file);
    if (actual < 0) return lfs_result((int)actual);
    if (rc) return lfs_result(rc);
    return (size_t)actual == size ? STEADKEY_OK : STEADKEY_ERR_VAULT_READ_LENGTH_MISMATCH;
}

static steadkey_result raw_read(const char *ns, const char *name, void *out, size_t *length)
{
    if (!out) {
        char path[NATIVE_PATH_SIZE];
        steadkey_result mapped = native_path(ns, name, path);
        if (mapped != STEADKEY_OK) return mapped;
        struct lfs_info info;
        const int rc = lfs_stat(&filesystem, path, &info);
        if (rc) return lfs_result(rc);
        if (info.type != LFS_TYPE_REG) return STEADKEY_ERR_VAULT_NATIVE_OBJECT_TYPE_MISMATCH;
        if (uncommitted_file(&info)) return STEADKEY_ERR_VAULT_ITEM_NOT_FOUND;
        *length = info.size;
        return STEADKEY_OK;
    }
    lfs_file_t file;
    size_t size;
    steadkey_result rc = raw_open_read(ns, name, &file, &size);
    if (rc != STEADKEY_OK) return rc;
    const size_t capacity = *length;
    *length = size;
    if (capacity < size) {
        (void)lfs_file_close(&filesystem, &file);
        return STEADKEY_ERR_BUFFER_TOO_SMALL;
    }
    return raw_read_close(&file, out, size);
}

static steadkey_result raw_commit(const char *ns, const char *name, const void *data, size_t length)
{
    char path[NATIVE_PATH_SIZE];
    steadkey_result mapped = native_path(ns, name, path);
    if (mapped != STEADKEY_OK) return mapped;
    int rc = ensure_parents(path);
    if (rc) return lfs_result(rc);
    lfs_file_t file;
    rc = lfs_file_open(&filesystem, &file, path, LFS_O_WRONLY | LFS_O_CREAT | LFS_O_TRUNC);
    if (rc) return lfs_result(rc);
    const lfs_ssize_t written = lfs_file_write(&filesystem, &file, data, (lfs_size_t)length);
    rc = lfs_file_close(&filesystem, &file);
    if (rc) return rc == LFS_ERR_NOSPC ? STEADKEY_ERR_NO_SPACE : STEADKEY_ERR_COMMIT_UNCONFIRMED;
    if (written < 0) return lfs_result((int)written);
    return (size_t)written == length ? STEADKEY_OK : STEADKEY_ERR_COMMIT_UNCONFIRMED;
}

static steadkey_result remove_path(const char *path)
{
    int rc = lfs_remove(&filesystem, path);
    return rc == LFS_ERR_IO ? STEADKEY_ERR_COMMIT_UNCONFIRMED : lfs_result(rc);
}

static steadkey_result raw_delete(const char *ns, const char *name)
{
    char path[NATIVE_PATH_SIZE];
    steadkey_result mapped = native_path(ns, name, path);
    if (mapped != STEADKEY_OK) return mapped;
    struct lfs_info info;
    int rc = lfs_stat(&filesystem, path, &info);
    if (rc) return lfs_result(rc);
    if (info.type != LFS_TYPE_REG) return STEADKEY_ERR_VAULT_NATIVE_OBJECT_TYPE_MISMATCH;
    steadkey_result result = remove_path(path);
    return result == STEADKEY_OK && uncommitted_file(&info) ? STEADKEY_ERR_VAULT_ITEM_NOT_FOUND : result;
}

/* For namespace deletion, check the whole directory before changing
 * anything. LittleFS adjusts the open directory cursor after each remove. */
static steadkey_result scan_empty_namespace(const char *path, lfs_dir_t *directory, bool reclaim)
{
    struct lfs_info info;
    int rc;
    while ((rc = lfs_dir_read(&filesystem, directory, &info)) > 0) {
        if (!strcmp(info.name, ".") || !strcmp(info.name, "..")) continue;
        if (!uncommitted_file(&info)) return STEADKEY_ERR_NAMESPACE_NOT_EMPTY;
        if (reclaim) {
            char item[NATIVE_PATH_SIZE];
            int length = snprintf(item, sizeof(item), "%s/%s", path, info.name);
            if (length < 0 || (size_t)length >= sizeof(item)) return STEADKEY_ERR_INVALID_ARGUMENT;
            steadkey_result result = remove_path(item);
            if (result != STEADKEY_OK) return result;
        }
    }
    return lfs_result(rc);
}

static steadkey_result empty_directory(const char *path, bool reclaim)
{
    lfs_dir_t directory;
    int rc = lfs_dir_open(&filesystem, &directory, path);
    if (rc) return lfs_result(rc);
    steadkey_result result = scan_empty_namespace(path, &directory, reclaim);
    rc = lfs_dir_close(&filesystem, &directory);
    if (result != STEADKEY_OK) return result;
    return rc ? lfs_result(rc) : reclaim ? remove_path(path) : STEADKEY_OK;
}

static steadkey_result raw_delete_namespace(const char *ns)
{
    char path[NATIVE_PATH_SIZE];
    native_path(ns, NULL, path);
    struct lfs_info info;
    int rc = lfs_stat(&filesystem, path, &info);
    if (rc) return lfs_result(rc);
    if (info.type != LFS_TYPE_DIR) return STEADKEY_ERR_VAULT_NATIVE_OBJECT_TYPE_MISMATCH;
    if (!bucketed(ns)) {
        steadkey_result result = remove_path(path);
        if (result != STEADKEY_ERR_NAMESPACE_NOT_EMPTY) return result;
        result = empty_directory(path, false);
        return result == STEADKEY_OK ? empty_directory(path, true) : result;
    }

    /* Validate the whole logical namespace before reclaiming empty buckets. */
    lfs_dir_t root;
    rc = lfs_dir_open(&filesystem, &root, path);
    if (rc) return lfs_result(rc);
    steadkey_result result = STEADKEY_OK;
    while ((rc = lfs_dir_read(&filesystem, &root, &info)) > 0) {
        if (!strcmp(info.name, ".") || !strcmp(info.name, "..")) continue;
        if (info.type != LFS_TYPE_DIR || info.name[0] < '0' || info.name[0] > '9' || info.name[1]) {
            result = STEADKEY_ERR_VAULT_NATIVE_OBJECT_TYPE_MISMATCH;
            break;
        }
        char child[NATIVE_PATH_SIZE];
        bucket_path(ns, (unsigned)(info.name[0] - '0'), child);
        result = empty_directory(child, false);
        if (result != STEADKEY_OK) break;
    }
    int closed = lfs_dir_close(&filesystem, &root);
    if (result != STEADKEY_OK) return result;
    if (rc < 0 || closed) return lfs_result(rc < 0 ? rc : closed);
    for (unsigned bucket = 0; bucket < VAULT_NAMESPACE_NATIVE_BUCKETS; ++bucket) {
        char child[NATIVE_PATH_SIZE];
        bucket_path(ns, bucket, child);
        result = empty_directory(child, true);
        if (result != STEADKEY_OK && result != STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return result;
    }
    return remove_path(path);
}

typedef struct storage_page storage_page;
static steadkey_result raw_list(const char *ns, storage_page *page);
static steadkey_result raw_load_frame(const char *ns, const char *name, size_t overhead,
    size_t limit, uint8_t **out, size_t *length);
#include "vault_storage_impl.inc"

static steadkey_result raw_load_frame(const char *ns, const char *name, size_t overhead,
    size_t limit, uint8_t **out, size_t *length)
{
    lfs_file_t file;
    size_t size;
    steadkey_result rc = raw_open_read(ns, name, &file, &size);
    if (rc != STEADKEY_OK) return rc;
    rc = validate_frame_size(size, overhead, limit);
    uint8_t *frame = rc == STEADKEY_OK ? malloc(size) : NULL;
    if (rc == STEADKEY_OK && !frame) rc = STEADKEY_ERR_NO_MEMORY;
    if (rc != STEADKEY_OK) {
        (void)lfs_file_close(&filesystem, &file);
        return rc;
    }
    rc = raw_read_close(&file, frame, size);
    if (rc != STEADKEY_OK) { free(frame); return rc; }
    *out = frame;
    *length = size;
    return STEADKEY_OK;
}

steadkey_result vault_erase_all(void)
{
    steadkey_result rc = prepare_flash();
    if (rc != STEADKEY_OK) return rc;
    if (mounted) {
        const int status = lfs_unmount(&filesystem);
        if (status != 0) return lfs_result(status);
        mounted = false;
    }
    erase_incomplete = true;
    /* Discard every live cursor, including ones with prefetched old names. */
    for (size_t i = 0; i < NS_COUNT; ++i)
        if (namespace_revision[i] && !++namespace_revision[i]) ++namespace_revision[i];
    rc = erase_partition();
    if (rc != STEADKEY_OK) return rc;
    if (!blank_partition()) return STEADKEY_ERR_IO_FAILURE;
    erase_incomplete = false;
    return STEADKEY_OK;
}

static steadkey_result list_directory(const char *path, storage_page *page)
{
    lfs_dir_t directory;
    int rc = lfs_dir_open(&filesystem, &directory, path);
    if (rc) return lfs_result(rc);
    struct lfs_info info;
    steadkey_result result = STEADKEY_OK;
    /* LittleFS directories are ordered by filename (on-disk SPEC). The
     * opaque tell/seek position resumes a bounded page without reading all
     * preceding filenames again. The common cursor rejects stale revisions. */
    if (page->names && page->native_position) rc = lfs_dir_seek(&filesystem, &directory, page->native_position);
    const size_t pre = page->names ? strlen(page->prefix) : 0;
    if (!rc) while ((rc = lfs_dir_read(&filesystem, &directory, &info)) > 0) {
        if (!strcmp(info.name, ".") || !strcmp(info.name, "..")) continue;
        if (uncommitted_file(&info)) continue;
        if (pre && strncmp(info.name, page->prefix, pre) > 0) break;
        result = info.type == LFS_TYPE_REG ? page_add(page, info.name) : STEADKEY_ERR_VAULT_NATIVE_OBJECT_TYPE_MISMATCH;
        if (result != STEADKEY_OK || (page->names && page->count == page->limit)) break;
    }
    if (page->names && result == STEADKEY_OK && rc >= 0) {
        lfs_soff_t position = lfs_dir_tell(&filesystem, &directory);
        if (position < 0) rc = position;
        else page->native_position = (uint32_t)position;
    }
    int closed = lfs_dir_close(&filesystem, &directory);
    return result != STEADKEY_OK ? result : lfs_result(rc < 0 ? rc : closed);
}

typedef struct {
    lfs_dir_t directory;
    vault_item_filename head;
    uint32_t position;
    bool opened, ready;
} bucket_cursor;

/* Leave the cursor at the start of the next candidate for the next page.
 * No persistent directory handles or decrypted data survive a call. */
static steadkey_result next_bucket_item(bucket_cursor *cursor, storage_page *page)
{
    struct lfs_info info;
    cursor->ready = false;
    for (;;) {
        lfs_soff_t position = lfs_dir_tell(&filesystem, &cursor->directory);
        if (position < 0) return lfs_result(position);
        int rc = lfs_dir_read(&filesystem, &cursor->directory, &info);
        if (rc < 0) return lfs_result(rc);
        if (!rc) { cursor->position = UINT32_MAX; return STEADKEY_OK; }
        if (!strcmp(info.name, ".") || !strcmp(info.name, "..") || uncommitted_file(&info)) continue;
        if (info.type != LFS_TYPE_REG) return STEADKEY_ERR_VAULT_NATIVE_OBJECT_TYPE_MISMATCH;
        const size_t length = strnlen(info.name, VAULT_ITEM_NAME_BYTES + 1);
        if (!valid_name(info.name, length)) return STEADKEY_ERR_VAULT_NAMESPACE_ENTRY_NAME_INVALID;
        size_t pre = strlen(page->prefix), suf = strlen(page->suffix);
        if (pre && strncmp(info.name, page->prefix, pre) > 0) {
            cursor->position = UINT32_MAX;
            return STEADKEY_OK;
        }
        if (length < pre + suf || memcmp(info.name, page->prefix, pre) ||
            memcmp(info.name + length - suf, page->suffix, suf) || strcmp(info.name, page->after) <= 0) continue;
        cursor->head = (vault_item_filename){0};
        memcpy(cursor->head.text, info.name, length);
        cursor->position = (uint32_t)position;
        cursor->ready = true;
        return STEADKEY_OK;
    }
}

static steadkey_result raw_list(const char *ns, storage_page *page)
{
    char path[NATIVE_PATH_SIZE];
    if (!bucketed(ns)) {
        native_path(ns, NULL, path);
        return list_directory(path, page);
    }
    /* Counting/size preflight need neither a merge nor cursor state. */
    if (!page->names) {
        for (unsigned i = 0; i < VAULT_NAMESPACE_NATIVE_BUCKETS; ++i) {
            bucket_path(ns, i, path);
            steadkey_result rc = list_directory(path, page);
            if (rc != STEADKEY_OK && rc != STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return rc;
        }
        return STEADKEY_OK;
    }
    bucket_cursor cursors[VAULT_NAMESPACE_NATIVE_BUCKETS] = {0};
    steadkey_result result = STEADKEY_OK;
    for (unsigned i = 0; i < VAULT_NAMESPACE_NATIVE_BUCKETS; ++i) {
        bucket_cursor *cursor = &cursors[i];
        cursor->position = page->native_bucket_positions[i];
        if (cursor->position == UINT32_MAX) continue;
        bucket_path(ns, i, path);
        int rc = lfs_dir_open(&filesystem, &cursor->directory, path);
        if (rc == LFS_ERR_NOENT) { cursor->position = UINT32_MAX; continue; }
        if (rc) { result = lfs_result(rc); break; }
        cursor->opened = true;
        if (cursor->position) rc = lfs_dir_seek(&filesystem, &cursor->directory, cursor->position);
        if (rc) { result = lfs_result(rc); break; }
        result = next_bucket_item(cursor, page);
        if (result != STEADKEY_OK) break;
    }
    while (result == STEADKEY_OK && page->count < page->limit) {
        int smallest = -1;
        for (unsigned i = 0; i < VAULT_NAMESPACE_NATIVE_BUCKETS; ++i) {
            if (!cursors[i].ready) continue;
            if (smallest < 0 || strcmp(cursors[i].head.text, cursors[smallest].head.text) < 0)
                smallest = (int)i;
        }
        if (smallest < 0) break;
        for (unsigned i = 0; i < VAULT_NAMESPACE_NATIVE_BUCKETS; ++i) {
            if (i != (unsigned)smallest && cursors[i].ready &&
                !strcmp(cursors[i].head.text, cursors[smallest].head.text)) {
                result = STEADKEY_ERR_VAULT_NAMESPACE_DUPLICATE_KEY;
                break;
            }
        }
        if (result != STEADKEY_OK) break;
        bucket_cursor *cursor = &cursors[smallest];
        result = page_add(page, cursor->head.text);
        if (result == STEADKEY_OK) result = next_bucket_item(cursor, page);
    }
    for (unsigned i = 0; i < VAULT_NAMESPACE_NATIVE_BUCKETS; ++i) {
        if (cursors[i].opened) {
            int rc = lfs_dir_close(&filesystem, &cursors[i].directory);
            if (result == STEADKEY_OK && rc) result = lfs_result(rc);
        }
    }
    if (result == STEADKEY_OK)
        for (unsigned i = 0; i < VAULT_NAMESPACE_NATIVE_BUCKETS; ++i)
            page->native_bucket_positions[i] = cursors[i].position;
    return result;
}

typedef struct {
    uint8_t seen[(MAX_BLOCKS + 7) / 8];
    uint32_t used;
    bool invalid;
} block_usage;

static int capacity_block(void *context, lfs_block_t block)
{
    block_usage *usage = context;
    if (block >= block_count) {
        usage->invalid = true;
        return LFS_ERR_CORRUPT;
    }
    const uint8_t bit = (uint8_t)(1u << (block & 7u));
    if (!(usage->seen[block >> 3] & bit)) {
        usage->seen[block >> 3] |= bit;
        ++usage->used;
    }
    return 0;
}

steadkey_result vault_read_capacity(vault_storage_info *out)
{
    if (!out) return STEADKEY_ERR_INVALID_ARGUMENT;
    const steadkey_result rc = raw_prepare(false);
    if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) {
        /* Fully blank partition: report free space without formatting.
         * LittleFS will allocate the root metadata pair on first format. */
        *out = (vault_storage_info){.partition_bytes = block_count * FLASH_SECTOR_SIZE,
            .writable_estimate_bytes = (block_count - 2) * FLASH_SECTOR_SIZE};
        return STEADKEY_OK;
    }
    if (rc != STEADKEY_OK) return rc;

    block_usage usage = {0};
    const int traversed = lfs_fs_traverse(&filesystem, capacity_block, &usage);
    if (usage.invalid) return STEADKEY_ERR_VAULT_CAPACITY_STATS_INVALID;
    if (traversed) return lfs_result(traversed);
    *out = (vault_storage_info){.partition_bytes = block_count * FLASH_SECTOR_SIZE,
        .used_bytes = usage.used * FLASH_SECTOR_SIZE,
        .writable_estimate_bytes = (block_count - usage.used) * FLASH_SECTOR_SIZE};
    return STEADKEY_OK;
}
