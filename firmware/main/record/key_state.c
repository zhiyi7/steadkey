#include "key_state.h"
#include "record_crypto.h"
#include "record_utils.h"
#include "steadkey_record_namespace.h"
#include "common/byte_order.h"
#include "hal/random.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"
#include <stdlib.h>
#include <string.h>

enum { HEADER = 24, LIMIT = 1024, MAX_FIELDS = 32,
       COPY_A = 0, COPY_B, LEGACY_CHECK };
#define STATE(name) STEADKEY_RECORD_NS_STATE "/" name
#define STATE_B(name) STEADKEY_RECORD_NS_STATE_B "/" name

#define RESERVE_NAME "reserve.tmp"
/* Serialized by the business worker. Never retain record contents between reads. */
static bool copies_match[KEY_OATH + 1];

void key_state_invalidate(key_domain d)
{
    copies_match[d] = false;
}

static bool write_reserve(size_t size)
{
    uint8_t *padding = calloc(1, size);
    if (!padding) return false;
    vault_item_key key = {0};
    steadkey_result rc = record_prepare_root_key(STEADKEY_SCOPE_DEVICE, RESERVE_NAME, &key);
    if (!rc) rc = vault_write_item(STATE(RESERVE_NAME), &key, padding, size);
    mbedtls_platform_zeroize(&key, sizeof(key));
    free(padding);
    return !rc;
}

void key_state_init_reserve(void)
{
    if (vault_item_exists(STATE(RESERVE_NAME)) == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND)
        (void)write_reserve(24 * 1024);
}

static const char *path(key_domain d, unsigned slot)
{
    static const char *const paths[][3] = {
        {STATE("pin_key_a"), STATE_B("pin_key_b"), STATE("pin_check")},
        {STATE("oath_key_a"), STATE_B("oath_key_b"), STATE("oath_check")}
    };
    return paths[d - 1][slot];
}

typedef struct {
    uint8_t *bytes, *id, *credential, *profile, *sealed;
    size_t length;
    uint64_t generation;
} state;

typedef struct {
    uint8_t copies[2][LIMIT], next[LIMIT], scratch[LIMIT];
    state source[2], target;
    bool missing[2];
} workspace;

static void release(workspace *w)
{
    mbedtls_platform_zeroize(w, sizeof(*w));
    free(w);
}

static size_t credential_size(key_domain d) { return d == KEY_PIN ? 3 + CHECK_SIZE : 18; }

static uint8_t area(key_domain d, const uint8_t *c)
{
    if (d == KEY_OATH) return c[1] <= 1 && (c[0] == 'a' || c[0] == 'b') ? c[0] : 0;
    if (c[1] > 1 || !((c[0] == 1 && c[2] == CHECK_SIZE) ||
        (c[0] == 2 && c[2] >= 4 && c[2] <= 63))) return 0;
    return c[1] ? 'b' : 'a';
}

static uint8_t profile(key_domain d, const uint8_t *c)
{
    return d == KEY_PIN ? 1 : 2 + c[1];
}

static steadkey_result parse(key_domain d, uint8_t *p, size_t n, state *s)
{
    *s = (state){.bytes = p, .length = n};
    if (n < HEADER || n > LIMIT || memcmp(p, "SKKS", 4)) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    if (p[4] != 1 || steadkey_read_be16(p + 14)) return STEADKEY_ERR_CRYPTO_OPERATION_UNSUPPORTED;
    size_t pos = steadkey_read_be16(p + 6);
    s->generation = steadkey_read_be64(p + 16);
    if (pos < HEADER || pos > n || steadkey_read_be32(p + 8) != n || p[12] != d || !s->generation)
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    unsigned previous = 0, count = 0;
    while (pos < n) {
        if (n - pos < 4 || ++count > MAX_FIELDS) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
        const unsigned type = steadkey_read_be16(p + pos), id = type & 0x7fff;
        const size_t size = steadkey_read_be16(p + pos + 2);
        pos += 4;
        if (id <= previous || size > n - pos) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
        previous = id;
        uint8_t *v = p + pos;
        pos += size;
        if (id > 6) {
            if (type & 0x8000) return STEADKEY_ERR_CRYPTO_OPERATION_UNSUPPORTED;
            continue;
        }
        const size_t sizes[] = {0, 16, 1 + credential_size(d), 1, 1, 1, 60};
        if (id != count || !(type & 0x8000) || !size) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
        if (id == 2 && *v != 1) return STEADKEY_ERR_CRYPTO_OPERATION_UNSUPPORTED;
        if (size != sizes[id]) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
        switch (id) {
        case 1: s->id = v; break;
        case 2:
            s->credential = v + 1;
            if (!p[13] || area(d, s->credential) != p[13]) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
            break;
        case 3:
            if (*v != profile(d, s->credential))
                return d == KEY_OATH && (*v == 2 || *v == 3) ?
                    STEADKEY_ERR_RECORD_FORMAT_INVALID : STEADKEY_ERR_CRYPTO_OPERATION_UNSUPPORTED;
            s->profile = v;
            break;
        case 4: case 5:
            if (*v != 1) return STEADKEY_ERR_CRYPTO_OPERATION_UNSUPPORTED;
            break;
        case 6: s->sealed = v; break;
        }
    }
    return s->sealed ? STEADKEY_OK : STEADKEY_ERR_RECORD_FORMAT_INVALID;
}

static steadkey_result prepare(key_domain d, uint8_t *p, const state *old, const uint8_t *c, state *s)
{
    if (old->generation == UINT64_MAX) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    size_t n = old->length;
    if (old->generation) {
        /* Patch in place to preserve the minor version, extra header and optional TLVs. */
        memcpy(p, old->bytes, n);
        memcpy(p + (old->credential - old->bytes), c, credential_size(d));
        p[old->profile - old->bytes] = profile(d, c);
    } else {
        memcpy(p, "SKKS", 4);
        p[4] = 1;
        steadkey_write_be16(p + 6, HEADER);
        p[12] = d;
        p[13] = area(d, c);
        n = HEADER;
        const size_t sizes[] = {0, 16, 1 + credential_size(d), 1, 1, 1, 60};
        for (unsigned i = 1; i <= 6; ++i) {
            steadkey_write_be16(p + n, 0x8000 | i);
            steadkey_write_be16(p + n + 2, sizes[i]);
            n += 4;
            if (i == 2) memcpy(p + n + 1, c, credential_size(d));
            if (i >= 2 && i <= 5) p[n] = i == 3 ? profile(d, c) : 1;
            n += sizes[i];
        }
        steadkey_write_be32(p + 8, n);
    }
    steadkey_write_be64(p + 16, old->generation + 1);
    return parse(d, p, n, s);
}

static steadkey_result envelope(const state *s, const uint8_t kek[32], vault_item_key *dek, bool seal)
{
    static const uint8_t label[] = "SteadKey DEK v1";
    uint8_t aad[sizeof(label) - 1 + 20], plain[32];
    memcpy(aad, label, sizeof(label) - 1);
    aad[sizeof(label) - 1] = s->bytes[12];
    memcpy(aad + sizeof(label), s->id, 16);
    aad[sizeof(aad) - 3] = *s->profile;
    aad[sizeof(aad) - 2] = aad[sizeof(aad) - 1] = 1;
    steadkey_result rc = STEADKEY_OK;
    if (seal) rc = vault_seal(kek, aad, sizeof(aad), dek->bytes, 32, s->sealed, 60);
    if (!rc) rc = vault_unseal(kek, aad, sizeof(aad), s->sealed, 60, plain, sizeof(plain));
    if (rc == STEADKEY_ERR_CRYPTO_SIGNATURE_INVALID || (!rc && seal && mbedtls_ct_memcmp(plain, dek->bytes, 32)))
        rc = STEADKEY_ERR_DATA_CORRUPT;
    if (!rc && !seal) memcpy(dek->bytes, plain, 32);
    mbedtls_platform_zeroize(plain, sizeof(plain));
    return rc;
}

static steadkey_result io(key_domain d, unsigned slot, uint8_t *out, size_t *n,
    const uint8_t *write, size_t length)
{
    const char *name = path(d, slot);
    vault_item_key key = {0};
    steadkey_result rc = record_prepare_root_key(d == KEY_PIN ? STEADKEY_SCOPE_VAULT : STEADKEY_SCOPE_OATH,
        strrchr(name, '/') + 1, &key);
    if (d == KEY_PIN && rc == STEADKEY_ERR_FIXED_RECORD_ROOT_UNAVAILABLE) rc = STEADKEY_ERR_PIN_ROOT_KEY_UNAVAILABLE;
    if (!rc && write) rc = vault_write_item(name, &key, write, length);
    if (!rc) rc = vault_read_item(name, &key, out, LIMIT, n);
    if (!rc && write && (*n != length || mbedtls_ct_memcmp(write, out, length))) rc = STEADKEY_ERR_COMMIT_UNCONFIRMED;
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

static steadkey_result drop(key_domain d, unsigned slot)
{
    steadkey_result rc = vault_delete_item(path(d, slot));
    return rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? STEADKEY_OK : rc;
}

static steadkey_result put(key_domain d, unsigned slot, const uint8_t *bytes, size_t n, workspace *w)
{
    /* Migration writes B first. A missing A with a surviving B can also
     * mean power failed before retiring the old Check. Retry on repair. */
    if (slot == COPY_A && w->missing[COPY_A] && (w->source[COPY_A].bytes || w->source[COPY_B].bytes)) {
        steadkey_result rc = drop(d, LEGACY_CHECK);
        if (rc) return rc;
    }
    size_t actual;
    return io(d, slot, w->scratch, &actual, bytes, n);
}

steadkey_result key_state_clear(key_domain d)
{
    key_state_invalidate(d);
    steadkey_result rc = drop(d, LEGACY_CHECK);
    if (!rc) rc = drop(d, COPY_B);
    return rc ? rc : drop(d, COPY_A);
}

static bool same(const state *a, const state *b)
{
    return a->length == b->length && !mbedtls_ct_memcmp(a->bytes, b->bytes, a->length);
}

static steadkey_result load(key_domain d, workspace *w, bool reading)
{
    /* Commits still inspect both targets. Any failed read leaves the pair unchecked. */
    const bool primary_only = reading && copies_match[d];
    key_state_invalidate(d);
    for (unsigned i = 0; i < 2; ++i) {
        size_t n;
        steadkey_result rc = io(d, COPY_A + i, w->copies[i], &n, NULL, 0);
        w->missing[i] = rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND;
        if (w->missing[i] || rc == STEADKEY_ERR_VAULT_RECORD_AUTHENTICATION_FAILED ||
            rc == STEADKEY_ERR_VAULT_ENVELOPE_FORMAT_INVALID ||
            (reading && rc == STEADKEY_ERR_DATA_CORRUPT)) continue;
        if (rc) return rc;
        rc = parse(d, w->copies[i], n, &w->source[i]);
        if (rc) return rc;
        if (primary_only && i == COPY_A) {
            copies_match[d] = true;
            return STEADKEY_OK;
        }
    }
    state *a = &w->source[0], *b = &w->source[1];
    if (!a->bytes && !b->bytes) {
        if (!w->missing[COPY_A] || !w->missing[COPY_B]) return STEADKEY_ERR_DATA_CORRUPT;
        size_t n;
        uint8_t *p = w->copies[COPY_A];
        steadkey_result rc = io(d, LEGACY_CHECK, p, &n, NULL, 0);
        if (rc) return rc;
        if (n != credential_size(d) || !area(d, p)) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
        *a = (state){.bytes = p, .length = n, .credential = p};
        return STEADKEY_OK;
    }
    if (!a->bytes || !b->bytes) return STEADKEY_OK;
    if (a->generation == b->generation) {
        if (!same(a, b)) return STEADKEY_ERR_RECORD_BINDING_MISMATCH;
        copies_match[d] = true;
        return STEADKEY_OK;
    }

    /* Every update replaces the older or missing copy first. */
    state *old = a->generation < b->generation ? a : b;
    state *newer = old == a ? b : a;
    if (newer->generation - old->generation != 1 || area(d, old->credential) != area(d, newer->credential) ||
        (memcmp(old->id, newer->id, 16) &&
         mbedtls_ct_memcmp(old->credential, newer->credential, credential_size(d))))
        return STEADKEY_ERR_RECORD_BINDING_MISMATCH;
    *old = (state){0}; /* Repair only after the selected envelope opens. */
    return STEADKEY_OK;
}

static state *active(workspace *w) { return &w->source[!w->source[0].bytes]; }

steadkey_result key_state_read(key_domain d, uint8_t *c, bool *legacy)
{
    workspace *w = calloc(1, sizeof(*w));
    if (!w) return STEADKEY_ERR_NO_MEMORY;
    steadkey_result rc = load(d, w, true);
    if (!rc) {
        memcpy(c, active(w)->credential, credential_size(d));
        if (legacy) *legacy = !active(w)->generation;
    }
    release(w);
    return rc;
}

static steadkey_result publish(key_domain d, key_operation op, const uint8_t *c, const uint8_t kek[32],
    vault_item_key *dek, workspace *w)
{
    state *old = active(w), *target = &w->target;
    if (old->bytes && area(d, old->credential) != area(d, c)) return STEADKEY_ERR_RECORD_BINDING_MISMATCH;
    if (old->bytes && op != KEY_CHANGE && mbedtls_ct_memcmp(old->credential, c, credential_size(d)))
        return STEADKEY_ERR_RECORD_BINDING_MISMATCH;
    steadkey_result rc = prepare(d, w->next, old, c, target);
    if (rc) return rc;
    if (op == KEY_INITIAL || op == KEY_RESTORE) rc = RANDOM_ARRAY(dek->bytes);
    if (!rc && (!old->generation || op == KEY_RESTORE)) rc = random_bytes(target->id, 16);
    if (!rc) rc = envelope(target, kek, dek, true);
    if (rc) return rc;
    /* Preserve the current copy until its peer holds the complete new state. */
    const unsigned first = w->source[COPY_A].bytes || !old->bytes ? COPY_B : COPY_A;
    key_state_invalidate(d);
    bool released = false;
    for (unsigned i = 0; i < 2; ++i) {
        rc = put(d, first ^ i, target->bytes, target->length, w);
        if (rc == STEADKEY_ERR_NO_SPACE && !released &&
            (op == KEY_CHANGE || (d == KEY_OATH && op == KEY_INITIAL && c[1])) &&
            !vault_delete_item(STATE(RESERVE_NAME))) {
            released = true;
            rc = put(d, first ^ i, target->bytes, target->length, w);
        }
        if (rc) return rc;
    }
    copies_match[d] = true;
    if (released && !write_reserve(24 * 1024)) (void)write_reserve(16 * 1024);
    return STEADKEY_OK;
}

steadkey_result key_state_commit(key_domain d, key_operation op, const uint8_t *c, const uint8_t kek[32],
    vault_item_key *dek)
{
    workspace *w = calloc(1, sizeof(*w));
    if (!w) return STEADKEY_ERR_NO_MEMORY;
    steadkey_result rc = load(d, w, false);
    if (op == KEY_INITIAL) {
        if (!rc) rc = STEADKEY_ERR_ALREADY_EXISTS;
        else if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) rc = STEADKEY_OK;
    }
    if (!rc) rc = publish(d, op, c, kek, dek, w);
    release(w);
    return rc;
}

steadkey_result key_state_open(key_domain d, const uint8_t *c, const uint8_t kek[32],
    vault_item_key *dek, bool writable, legacy_key_fn legacy_key)
{
    workspace *w = calloc(1, sizeof(*w));
    if (!w) {
        mbedtls_platform_zeroize(dek, sizeof(*dek));
        return STEADKEY_ERR_NO_MEMORY;
    }
    steadkey_result rc = load(d, w, true);
    state *s = active(w);
    if (!rc && mbedtls_ct_memcmp(c, s->credential, credential_size(d))) rc = STEADKEY_ERR_RECORD_BINDING_MISMATCH;
    if (!rc && s->generation) {
        rc = envelope(s, kek, dek, false);
        /* The verified copy is committed. Repair is optional and retried on the next writable open. */
        if (!rc && writable && !copies_match[d])
            copies_match[d] = put(d, w->source[0].bytes ? COPY_B : COPY_A, s->bytes, s->length, w) == STEADKEY_OK;
    } else if (!rc) {
        if (legacy_key) rc = legacy_key(c, dek);
        if (!rc && writable) rc = publish(d, KEY_UPGRADE, c, kek, dek, w);
    }
    if (rc) mbedtls_platform_zeroize(dek, sizeof(*dek));
    release(w);
    return rc;
}
