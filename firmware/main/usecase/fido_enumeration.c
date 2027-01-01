#include "fido_internal.h"
#include "pin_vault.h"
#include "record/banked_record.h"
#include "record/record_utils.h"
#include "hal/crypto.h"
#include "mbedtls/platform_util.h"
#include <stdlib.h>
#include <string.h>

/* Only IDs are shared between RP and credential enumeration under one
 * standard grant. They are lookup hints, never evidence of membership. */
enum { CM_INDEX_BUDGET = 4096, CM_RP_BUDGET = 4096 };
static struct {
    passkey_credential_id *ids;
    uint32_t revision, grant, owner;
    uint16_t count;
    char area;
} directory;

static struct {
    passkey_credential_id *ids;
    uint8_t *names;
    size_t used, offset;
    uint16_t next, count;
    uint16_t id_count, capacity;
    uint32_t revision;
    bool readonly_only, list_rps, no_projection;
    size_t name_capacity;
    passkey_rp_id_hash rp;
} enumeration;

static void close_page(void)
{
    if (enumeration.names) mbedtls_platform_zeroize(enumeration.names, enumeration.used);
    if (enumeration.ids) mbedtls_platform_zeroize(enumeration.ids, enumeration.capacity * sizeof(*enumeration.ids));
    free(enumeration.names);
    free(enumeration.ids);
    memset(&enumeration, 0, sizeof(enumeration));
}

static void close_directory(void)
{
    if (directory.ids) mbedtls_platform_zeroize(directory.ids, directory.count * sizeof(*directory.ids));
    free(directory.ids);
    memset(&directory, 0, sizeof(directory));
}

void fido_end_enumeration(void)
{
    close_page();
    close_directory();
}

static steadkey_result append_id(const passkey_credential_id *id, uint32_t resident)
{
    if (enumeration.id_count == enumeration.capacity) {
        unsigned n = enumeration.capacity ? 2u * enumeration.capacity : 4;
        /* RP scans know the upper bound. Only the uncached tail needs IDs. */
        const unsigned bound = resident ? resident - enumeration.count + enumeration.id_count : UINT16_MAX;
        if (n > bound) n = bound;
        void *ids = realloc(enumeration.ids, n * sizeof(*enumeration.ids));
        if (!ids) return STEADKEY_ERR_NO_MEMORY;
        enumeration.ids = ids;
        enumeration.capacity = (uint16_t)n;
    }
    enumeration.ids[enumeration.id_count++] = *id;
    return STEADKEY_OK;
}

/* The packed prefix holds only RP names. When it fills, continue with
 * ID-only entries. The optional cache must never truncate a response. */
static bool remember_rp(const passkey_item_summary *account)
{
    size_t n = enumeration.used;
    if (enumeration.id_count || n + 1 + account->rp_length > enumeration.name_capacity) return false;
    enumeration.names[n++] = (uint8_t)account->rp_length;
    memcpy(enumeration.names + n, account->rp, account->rp_length);
    enumeration.used = n + account->rp_length;
    return true;
}

static steadkey_result cm_project(const passkey_record_context *storage, const passkey_credential_id *id,
    const passkey_open_record *row, passkey_readonly_summary *summary)
{
    if (!enumeration.no_projection) {
        steadkey_result rc = passkey_check_projection(storage, row, summary);
        if (rc != STEADKEY_ERR_PASSKEY_SUMMARY_NOT_FOUND) return rc;
    }
    passkey_rp_id_hash hash;
    memcpy(hash.bytes, row->proof + sizeof(id->bytes), sizeof(hash.bytes));
    fido_project_account(id, &row->data, &hash, summary);
    summary->public_key = row->public_key;
    return STEADKEY_OK;
}

static steadkey_result cm_complete(const passkey_open_record *row, fido_cm_result *result)
{
    steadkey_result rc = STEADKEY_OK;
    if (!row->public_key.bytes[0])
        rc = fido_public_from_row(&row->data, &result->summary.public_key);
    if (rc == STEADKEY_OK && row->data.has_large_blob_key) {
        rc = fido_large_blob_key(&row->data, result->blob_key);
        result->include_key = rc == STEADKEY_OK;
    }
    return rc;
}

static bool omit_projection(steadkey_result rc)
{
    return rc == STEADKEY_ERR_PASSKEY_SUMMARY_NOT_FOUND || record_is_damaged(rc) ||
        rc == STEADKEY_ERR_PASSKEY_CURRENT_SUMMARY_UNAVAILABLE;
}

static steadkey_result scan_page(const passkey_record_context *storage, bool indexed, uint32_t resident,
    fido_cm_result *result)
{
    vault_item_cursor cursor = {0};
    const passkey_rp_query query = rp_query(&enumeration.rp);
    const passkey_rp_query *filter = enumeration.list_rps ? NULL : &query;
    passkey_rp_id_hash *hashes = enumeration.list_rps ? calloc(resident, sizeof(*hashes)) : NULL;
    if (enumeration.list_rps && !hashes) return STEADKEY_ERR_NO_MEMORY;
    passkey_open_record *row = enumeration.readonly_only ? NULL : calloc(1, sizeof(*row));
    if (!enumeration.readonly_only && !row) { free(hashes); return STEADKEY_ERR_NO_MEMORY; }
    passkey_readonly_summary scratch;
    uint16_t at = 0;
    steadkey_result rc;
    for (;;) {
        passkey_credential_id id;
        if (indexed) {
            if (at == directory.count) { rc = STEADKEY_CURSOR_END; break; }
            id = directory.ids[at++];
            rc = passkey_open_unique(storage, &id, filter, row);
            if (rc == STEADKEY_ERR_RECORD_NOT_FOUND || record_is_damaged(rc)) continue;
        } else if (row) rc = passkey_open_next(storage, filter, &cursor, &id, row);
        else rc = passkey_find_many(storage, filter, &cursor, &id);
        if (rc != STEADKEY_OK) break;
        if (enumeration.list_rps && directory.ids) {
            if (directory.count >= resident) { rc = STEADKEY_ERR_STALE_CURSOR; break; }
            directory.ids[directory.count++] = id;
        }
        passkey_readonly_summary *summary = enumeration.count ? &scratch : &result->summary;
        rc = row ? cm_project(storage, &id, row, summary) :
            passkey_summary_find_unique(storage, &id, summary);
        if (omit_projection(rc)) continue;
        if (rc != STEADKEY_OK) break;
        if (enumeration.list_rps) {
            uint16_t i = 0;
            while (i < enumeration.count && memcmp(&hashes[i], &summary->account.rp_hash, sizeof(*hashes))) ++i;
            if (i < enumeration.count) continue;
            if (i >= resident) { rc = STEADKEY_ERR_STALE_CURSOR; break; }
            hashes[i] = summary->account.rp_hash;
        } else if (!enumeration.count && row) {
            rc = cm_complete(row, result);
            if (rc != STEADKEY_OK) break;
        }
        if (enumeration.count == UINT16_MAX) { rc = STEADKEY_ERR_VAULT_NAMESPACE_COUNT_LIMIT_REACHED; break; }
        /* The first result goes straight to the caller. Store every later
         * result exactly once, as a packed RP name or a credential ID. */
        if (enumeration.count && !(enumeration.list_rps && row && remember_rp(&summary->account))) {
            rc = append_id(&id, resident);
            if (rc != STEADKEY_OK) break;
        }
        ++enumeration.count;
    }
    free(hashes);
    if (row) { mbedtls_platform_zeroize(row, sizeof(*row)); free(row); }
    enumeration.offset = 0;
    return rc == STEADKEY_CURSOR_END && enumeration.count ? STEADKEY_OK : rc;
}

steadkey_result fido_begin_enumeration(bool list_rps, bool readonly_only, const passkey_rp_id_hash *rp,
    uint32_t grant, uint32_t owner, uint16_t *total, fido_cm_result *result)
{
    if (!total || !result || (!list_rps && !rp)) return STEADKEY_ERR_INVALID_ARGUMENT;
    close_page();
    *total = 0;
    *result = (fido_cm_result){.first = true};
    fido_records access = {0};
    steadkey_result rc = fido_open_records(!readonly_only, &access);
    if (rc == STEADKEY_ERR_RECORD_NOT_FOUND) rc = STEADKEY_CURSOR_END;
    if (rc != STEADKEY_OK) goto done;
    enumeration.revision = fido_catalog_revision();
    enumeration.list_rps = list_rps;
    enumeration.readonly_only = readonly_only;
    if (rp) enumeration.rp = *rp;
    if (list_rps || readonly_only || directory.revision != enumeration.revision ||
        directory.grant != grant || directory.owner != owner || directory.area != access.storage.area)
        close_directory();
    const bool indexed = directory.ids != NULL;
    uint32_t resident = 0;
    if (list_rps) {
        rc = record_banked_count(RECORD_BANK_PASSKEY, access.storage.area, &resident);
        if (rc != STEADKEY_OK) goto done;
        if (!resident) { rc = STEADKEY_CURSOR_END; goto done; }
        if (resident > UINT16_MAX) { rc = STEADKEY_ERR_VAULT_NAMESPACE_COUNT_LIMIT_REACHED; goto done; }
        if (!readonly_only) {
            if (resident <= CM_INDEX_BUDGET / sizeof(*directory.ids)) {
                directory.ids = calloc(resident, sizeof(*directory.ids));
                directory.revision = enumeration.revision;
                directory.area = access.storage.area;
                directory.grant = grant;
                directory.owner = owner;
            }
            if (resident > 1) {
                const size_t bytes = (resident - 1) * 48u;
                const size_t limit = bytes < CM_RP_BUDGET ? bytes : CM_RP_BUDGET;
                enumeration.names = malloc(limit);
                if (enumeration.names) enumeration.name_capacity = limit;
            }
        }
    }
    if (!readonly_only) {
        uint32_t count = 0;
        rc = record_banked_count(RECORD_BANK_PASSKEY_SUMMARY, access.storage.area, &count);
        if (rc != STEADKEY_OK) goto done;
        enumeration.no_projection = !count;
    }
    rc = scan_page(&access.storage, indexed, resident, result);
    if (rc == STEADKEY_OK) {
        *total = enumeration.count;
        result->more = ++enumeration.next < enumeration.count;
    }
done:
    mbedtls_platform_zeroize(&access, sizeof(access));
    if (rc != STEADKEY_OK) fido_end_enumeration();
    else if (!result->more) close_page();
    return rc;
}

steadkey_result fido_next_summary(fido_cm_result *result)
{
    if (!result) return STEADKEY_ERR_INVALID_ARGUMENT;
    *result = (fido_cm_result){0};
    if (!enumeration.count) return STEADKEY_CURSOR_END;
    steadkey_result rc = STEADKEY_ERR_STALE_CURSOR;
    if (enumeration.revision != fido_catalog_revision() || enumeration.next >= enumeration.count) goto done;
    if (!enumeration.readonly_only && !pin_vault_is_unlocked()) rc = STEADKEY_ERR_ACCESS_DENIED;
    else if (enumeration.offset < enumeration.used) {
        passkey_item_summary *account = &result->summary.account;
        account->rp_length = enumeration.names[enumeration.offset++];
        memcpy(account->rp, enumeration.names + enumeration.offset, account->rp_length);
        enumeration.offset += account->rp_length;
        rc = steadkey_crypto_result(steadkey_sha256((const uint8_t *)account->rp,
            account->rp_length, account->rp_hash.bytes));
    } else {
        const uint16_t left = enumeration.count - enumeration.next;
        if (left > enumeration.id_count) goto done;
        const passkey_credential_id *id = &enumeration.ids[enumeration.id_count - left];
        if (enumeration.readonly_only) {
            rc = fido_find_summary(id, true, &result->summary);
        } else {
            fido_records access = {0};
            passkey_open_record row = {0};
            const passkey_rp_query query = rp_query(&enumeration.rp);
            rc = fido_open_records(true, &access);
            if (rc == STEADKEY_OK) rc = passkey_open_unique(&access.storage, id, enumeration.list_rps ? NULL : &query, &row);
            if (rc == STEADKEY_OK) rc = cm_project(&access.storage, id, &row, &result->summary);
            if (rc == STEADKEY_OK && !enumeration.list_rps) rc = cm_complete(&row, result);
            mbedtls_platform_zeroize(&row, sizeof(row));
            mbedtls_platform_zeroize(&access, sizeof(access));
        }
    }
    if (rc == STEADKEY_OK) result->more = ++enumeration.next < enumeration.count;
done:
    if (rc != STEADKEY_OK || !result->more) close_page();
    return rc;
}
