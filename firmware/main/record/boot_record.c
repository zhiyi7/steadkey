#include "record/boot_record.h"
#include "hal/vault_storage_private.h"
#include "record/record_crypto.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"

#include <string.h>

enum {
    SOURCE = 5, SLOT, DEVICE, GENERATIONS = DEVICE + 6,
    SOFTWARE = GENERATIONS + 8 * 16, RESERVED = SOFTWARE + KEY_SIZE,
    TAG = RESERVED + KEY_SIZE, ROOT_FRAME = TAG + KEY_SIZE,
    VAULT_LAYOUT_VERSION = 3, VAULT_LAYOUT_MASK = 0x0f,
};
_Static_assert((int)ROOT_FRAME == (int)VAULT_BOOT_ROOT_FRAME_SIZE, "root frame length");
static const uint8_t root_magic[] = {'S', 'K', 'R', 'B', 4};

static void encode_binding(const vault_root_binding *row, uint8_t wire[ROOT_FRAME])
{
    memcpy(wire, root_magic, sizeof(root_magic));
    wire[SOURCE] = row->source == VAULT_ROOT_HARDWARE ? ROOT_HARDWARE : ROOT_SOFTWARE;
    wire[SLOT] = row->slot;
    memcpy(wire + DEVICE, row->device_id, 6);
    const uint8_t *values[] = {
        row->vault_generation, row->device_generation, row->oath_generation, row->fido_generation,
        row->piv_generation, row->pgp_generation, row->otp_generation, row->bond_generation
    };
    for (size_t i = 0; i < sizeof(values) / sizeof(*values); ++i)
        memcpy(wire + GENERATIONS + i * 16, values[i], 16);
    memcpy(wire + SOFTWARE, row->software_root, KEY_SIZE);
    memset(wire + RESERVED, 0, KEY_SIZE); /* Keep the root binding frame size and tag offset. */
    wire[RESERVED] = VAULT_LAYOUT_VERSION;
}

static void decode_binding(const uint8_t wire[ROOT_FRAME], vault_root_binding *out)
{
    out->source = wire[SOURCE] == ROOT_HARDWARE ? VAULT_ROOT_HARDWARE : VAULT_ROOT_SOFTWARE;
    out->slot = wire[SLOT];
    memcpy(out->device_id, wire + DEVICE, 6);
    uint8_t *values[] = {
        out->vault_generation, out->device_generation, out->oath_generation, out->fido_generation,
        out->piv_generation, out->pgp_generation, out->otp_generation, out->bond_generation
    };
    for (size_t i = 0; i < sizeof(values) / sizeof(*values); ++i)
        memcpy(values[i], wire + GENERATIONS + i * 16, 16);
    memcpy(out->software_root, wire + SOFTWARE, KEY_SIZE);
}

static bool valid_shape(const uint8_t wire[ROOT_FRAME])
{
    static const uint8_t zero[KEY_SIZE];
    if (memcmp(wire, root_magic, sizeof(root_magic)) || memcmp(wire + GENERATIONS + 16, zero, 16))
        return false;
    if (wire[SOURCE] == ROOT_HARDWARE)
        return wire[SLOT] != ROOT_NO_BLOCK && !memcmp(wire + SOFTWARE, zero, sizeof(zero));
    return wire[SOURCE] == ROOT_SOFTWARE && wire[SLOT] == ROOT_NO_BLOCK &&
        memcmp(wire + SOFTWARE, zero, sizeof(zero)) != 0;
}

static steadkey_result binding_tag(const uint8_t wire[ROOT_FRAME], uint8_t tag[KEY_SIZE])
{
    static const uint8_t domain[] = "SteadKey root binding v4";
    uint8_t input[sizeof(domain) + TAG];
    uint8_t device_id[6];
    if (platform_device_id(device_id) != STEADKEY_OK) return STEADKEY_ERR_ROOT_BINDING_DEVICE_ID_UNAVAILABLE;
    if (mbedtls_ct_memcmp(device_id, wire + DEVICE, sizeof(device_id)))
        return STEADKEY_ERR_ROOT_BINDING_DEVICE_MISMATCH;
    memcpy(input, domain, sizeof(domain));
    memcpy(input + sizeof(domain), wire, TAG);
    steadkey_result rc;
    if (wire[SOURCE] == ROOT_HARDWARE) {
        if (!platform_root_usable(wire[SLOT])) rc = STEADKEY_ERR_ROOT_BINDING_HARDWARE_SLOT_UNAVAILABLE;
        else rc = platform_root_hmac(wire[SLOT], input, sizeof(input), tag) == STEADKEY_OK ?
            STEADKEY_OK : STEADKEY_ERR_CRYPTO_OPERATION_FAILED;
    } else {
        rc = steadkey_hmac(STEADKEY_HASH_SHA256, wire + SOFTWARE, KEY_SIZE, input, sizeof(input), tag) == STEADKEY_OK ?
            STEADKEY_OK : STEADKEY_ERR_CRYPTO_OPERATION_FAILED;
    }
    mbedtls_platform_zeroize(input, sizeof(input));
    return rc;
}

steadkey_result root_binding_find_unique(vault_root_binding *out)
{
    if (!out) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t wire[ROOT_FRAME], tag[KEY_SIZE];
    steadkey_result rc = vault_read_boot_frame(wire, sizeof(wire));
    if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) rc = STEADKEY_ERR_ROOT_BINDING_NOT_FOUND;
    if (rc == STEADKEY_OK && !valid_shape(wire)) rc = STEADKEY_ERR_RECORD_FORMAT_INVALID;
    if (rc == STEADKEY_OK) rc = binding_tag(wire, tag);
    if (rc == STEADKEY_OK && mbedtls_ct_memcmp(tag, wire + TAG, sizeof(tag)))
        rc = STEADKEY_ERR_ROOT_BINDING_AUTHENTICATION_FAILED;
    /* Older layouts use different physical paths. Export with the old firmware
     * and restore onto a freshly erased Vault; never silently open it as empty. */
    if (rc == STEADKEY_OK && (wire[RESERVED] & VAULT_LAYOUT_MASK) != VAULT_LAYOUT_VERSION)
        rc = STEADKEY_ERR_VAULT_BACKEND_LAYOUT_UNUSABLE;
    if (rc == STEADKEY_OK) decode_binding(wire, out);
    mbedtls_platform_zeroize(wire, sizeof(wire));
    mbedtls_platform_zeroize(tag, sizeof(tag));
    return rc;
}

steadkey_result root_binding_upsert(const vault_root_binding *row)
{
    if (!row || (row->source != VAULT_ROOT_HARDWARE && row->source != VAULT_ROOT_SOFTWARE))
        return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t wire[ROOT_FRAME] = {0};
    encode_binding(row, wire);
    steadkey_result rc = valid_shape(wire) ? binding_tag(wire, wire + TAG) : STEADKEY_ERR_INVALID_ARGUMENT;
    if (rc == STEADKEY_OK) rc = vault_write_boot_frame(wire, sizeof(wire));
    mbedtls_platform_zeroize(wire, sizeof(wire));
    return rc;
}
