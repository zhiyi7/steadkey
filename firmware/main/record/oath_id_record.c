#include "oath_id_record.h"
#include "totp_record.h"
#include <string.h>
#include "mbedtls/platform_util.h"

#include "record_utils.h"
#include "steadkey_record_namespace.h"

#define OATH_STATE(name) STEADKEY_RECORD_NS_STATE "/" name
/* The key purpose is the short state filename; HAL still binds the full record path. */
static const char *const check_path = OATH_STATE("oath_check");
static const char *const change_path[] = {OATH_STATE("oathchgold"), OATH_STATE("oathchgnew")};
_Static_assert(sizeof(oath_check_record) == 18, "OATH check layout");
_Static_assert(sizeof(oath_change_record) == 67, "OATH change layout");

steadkey_result oath_id_delete(void)
{
    return vault_delete_item(OATH_STATE("oath_id"));
}

static steadkey_result oath_state_read(const char *path, void *data, size_t size, steadkey_result missing)
{
    vault_item_key key = {0};
    steadkey_result rc = record_prepare_root_key(STEADKEY_SCOPE_OATH, path + sizeof(STEADKEY_RECORD_NS_STATE), &key);
    if (rc == STEADKEY_OK) rc = record_read_exact(path, &key, data, size, missing);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

static steadkey_result oath_state_write(const char *path, const void *data, size_t size)
{
    vault_item_key key = {0};
    steadkey_result rc = record_prepare_root_key(STEADKEY_SCOPE_OATH, path + sizeof(STEADKEY_RECORD_NS_STATE), &key);
    if (rc == STEADKEY_OK) rc = vault_write_item(path, &key, data, size);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

/* Standalone CCID RESET has no device-wide reset job. Keep this marker
 * until both banks, both copies, the ID and all intents are gone. */
static const uint8_t reset_marker[] = {'S','K','O','R',1};
steadkey_result oath_reset_pending(bool *pending)
{
    uint8_t marker[sizeof(reset_marker)];
    steadkey_result rc = oath_state_read(OATH_STATE("oath_reset"), marker, sizeof(marker),
        STEADKEY_ERR_VAULT_ITEM_NOT_FOUND);
    *pending = !rc;
    if (!rc && memcmp(marker, reset_marker, sizeof(marker))) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    return rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? STEADKEY_OK : rc;
}

steadkey_result oath_reset_mark(bool pending)
{
    return pending ? oath_state_write(OATH_STATE("oath_reset"), reset_marker, sizeof(reset_marker)) :
        vault_delete_item(OATH_STATE("oath_reset"));
}

steadkey_result oath_id_find_unique(oath_application_id *out)
{
    return out ? oath_state_read(OATH_STATE("oath_id"), out, sizeof(*out), STEADKEY_ERR_OATH_ID_NOT_FOUND) :
        STEADKEY_ERR_INVALID_ARGUMENT;
}

steadkey_result oath_id_upsert(const oath_application_id *data)
{
    return data ? oath_state_write(OATH_STATE("oath_id"), data, sizeof(*data)) : STEADKEY_ERR_INVALID_ARGUMENT;
}

steadkey_result oath_check_find_unique(oath_check_record *out)
{
    if (!out) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t wire[18];
    steadkey_result rc = key_state_read(KEY_OATH, wire, NULL);
    if (!rc) {
        out->area = wire[0];
        out->has_password = wire[1];
        memcpy(out->access_key, wire + 2, sizeof(out->access_key));
    }
    mbedtls_platform_zeroize(wire, sizeof(wire));
    return rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? STEADKEY_ERR_OATH_CHECK_NOT_FOUND : rc;
}

static steadkey_result oath_envelope(const oath_check_record *check, key_operation op,
    vault_item_key *dek, bool writable)
{
    uint8_t wire[18] = {check->area, check->has_password};
    memcpy(wire + 2, check->access_key, sizeof(check->access_key));
    vault_item_key base = {0}, wrap = {0};
    steadkey_result rc = record_prepare_root_key(STEADKEY_SCOPE_OATH, "totp-wrap-v1", &base);
    if (!rc) rc = record_mix_key(&base, wire + 1, check->has_password ? 17 : 1, &wrap);
    mbedtls_platform_zeroize(&base, sizeof(base));
    if (!rc && !op) {
        bool legacy;
        uint8_t current[18];
        rc = key_state_read(KEY_OATH, current, &legacy);
        mbedtls_platform_zeroize(current, sizeof(current));
        if (!rc && legacy) rc = totp_prepare_key(check->has_password ? check->access_key : NULL, dek);
        if (!rc) rc = key_state_open(KEY_OATH, wire, wrap.bytes, dek, writable);
    } else if (!rc) rc = key_state_commit(KEY_OATH, op, wire, wrap.bytes, dek, NULL);
    mbedtls_platform_zeroize(&wrap, sizeof(wrap));
    mbedtls_platform_zeroize(wire, sizeof(wire));
    return rc;
}

steadkey_result oath_key_open(const oath_check_record *check, vault_item_key *dek, bool writable)
{
    return oath_envelope(check, 0, dek, writable);
}

steadkey_result oath_key_commit(const oath_check_record *check, key_operation op, vault_item_key *dek)
{
    return oath_envelope(check, op, dek, true);
}

steadkey_result oath_check_upsert(const oath_check_record *data)
{
    return data ? oath_state_write(check_path, data, sizeof(*data)) : STEADKEY_ERR_INVALID_ARGUMENT;
}

steadkey_result oath_check_delete(void)
{
    return key_state_clear(KEY_OATH);
}

steadkey_result oath_change_find_unique(bool next, oath_change_record *out)
{
    return out ? oath_state_read(change_path[next], out, sizeof(*out), STEADKEY_ERR_OATH_CHANGE_RECORD_NOT_FOUND) :
        STEADKEY_ERR_INVALID_ARGUMENT;
}

steadkey_result oath_change_create(bool next, const oath_change_record *data)
{
    if (!data) return STEADKEY_ERR_INVALID_ARGUMENT;
    const steadkey_result exact = vault_item_exists(change_path[next]);
    if (exact != STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return exact == STEADKEY_OK ? STEADKEY_ERR_ALREADY_EXISTS : exact;
    return oath_state_write(change_path[next], data, sizeof(*data));
}

steadkey_result oath_change_delete(bool next)
{
    return vault_delete_item(change_path[next]);
}
