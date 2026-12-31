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

enum { HEADER = 24, LIMIT = 1024, INTENT = 72, MAX_FIELDS = 32,
       PRIMARY = 0, SECONDARY, JOURNAL };
#define STATE(name) STEADKEY_RECORD_NS_STATE "/" name
#define BACKUP(name) STEADKEY_RECORD_NS_STATE_BACKUP "/" name

#define RESERVE_NAME "reserve.tmp"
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
        {STATE("pin_check"), BACKUP("pin_key_b"), STATE("pin_key_tx")},
        {STATE("oath_check"), BACKUP("oath_key_b"), STATE("oath_key_tx")}
    };
    return paths[d - 1][slot];
}

typedef struct {
    uint8_t *bytes, *id, *credential, *profile, *sealed;
    size_t length;
    uint64_t generation;
} state;

typedef struct {
    uint8_t copies[2][LIMIT], tx[INTENT + LIMIT], scratch[INTENT + LIMIT];
    state source[2], target;
    bool missing[2], backup_corrupt;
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

static steadkey_result parse(key_domain d, uint8_t *p, size_t n, bool legacy, state *s)
{
    *s = (state){.bytes = p, .length = n};
    if (legacy && n == credential_size(d) && area(d, p)) {
        s->credential = p;
        return STEADKEY_OK;
    }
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
    return parse(d, p, n, false, s);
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
    if (!rc) rc = vault_read_item(name, &key, out, slot == JOURNAL ? INTENT + LIMIT : LIMIT, n);
    if (!rc && write && (*n != length || mbedtls_ct_memcmp(write, out, length))) rc = STEADKEY_ERR_COMMIT_UNCONFIRMED;
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

static steadkey_result put(key_domain d, unsigned slot, const uint8_t *bytes, size_t n, workspace *w)
{
    size_t actual;
    return io(d, slot, w->scratch, &actual, bytes, n);
}

static steadkey_result drop(key_domain d, unsigned slot)
{
    steadkey_result rc = vault_delete_item(path(d, slot));
    return rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? STEADKEY_OK : rc;
}

steadkey_result key_state_clear(key_domain d)
{
    for (unsigned i = JOURNAL; ; --i) {
        steadkey_result rc = drop(d, i);
        if (rc || i == PRIMARY) return rc;
    }
}

steadkey_result key_state_pending(key_domain d, bool *pending)
{
    steadkey_result rc = vault_item_exists(path(d, JOURNAL));
    *pending = !rc;
    return rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? STEADKEY_OK : rc;
}

static bool same(const state *a, const state *b)
{
    return a->length == b->length && !mbedtls_ct_memcmp(a->bytes, b->bytes, a->length);
}

static steadkey_result load(key_domain d, workspace *w, bool replay)
{
    if (!replay) {
        bool pending;
        steadkey_result rc = key_state_pending(d, &pending);
        if (rc) return rc;
        if (pending) return d == KEY_PIN ? STEADKEY_ERR_PIN_CHANGE_IN_PROGRESS : STEADKEY_ERR_OATH_CHANGE_IN_PROGRESS;
    }
    for (unsigned i = 0; i < 2; ++i) {
        size_t n;
        steadkey_result rc = io(d, PRIMARY + i, w->copies[i], &n, NULL, 0);
        /* Only a committed SKKS primary can serve reads with an unreadable backup. */
        if (rc == STEADKEY_ERR_DATA_CORRUPT && i == SECONDARY && !replay && w->source[PRIMARY].generation) {
            w->backup_corrupt = true;
            continue;
        }
        w->missing[i] = rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND;
        if (w->missing[i] || rc == STEADKEY_ERR_VAULT_RECORD_AUTHENTICATION_FAILED ||
            rc == STEADKEY_ERR_VAULT_ENVELOPE_FORMAT_INVALID) continue;
        if (rc) return rc;
        rc = parse(d, w->copies[i], n, !i, &w->source[i]);
        if (rc) return rc;
    }
    if (replay) return STEADKEY_OK;
    state *a = &w->source[0], *b = &w->source[1];
    if (!a->bytes && !b->bytes) return w->missing[0] && w->missing[1] ?
        STEADKEY_ERR_VAULT_ITEM_NOT_FOUND : STEADKEY_ERR_DATA_CORRUPT;
    if ((a->bytes && !a->generation && !w->missing[1]) || (a->bytes && b->bytes && !same(a, b)))
        return STEADKEY_ERR_RECORD_BINDING_MISMATCH;
    return STEADKEY_OK;
}

static state *active(workspace *w) { return &w->source[!w->source[0].bytes]; }

steadkey_result key_state_read(key_domain d, uint8_t *c, bool *legacy)
{
    workspace *w = calloc(1, sizeof(*w));
    if (!w) return STEADKEY_ERR_NO_MEMORY;
    steadkey_result rc = load(d, w, false);
    if (!rc) {
        memcpy(c, active(w)->credential, credential_size(d));
        if (legacy) *legacy = !active(w)->generation;
    }
    release(w);
    return rc;
}

/* SKTX v1: domain, operation, reserved, total length, operation ID,
 * source generation, source SHA-256, source length, reserved, target SKKS. */
static steadkey_result commit_transaction(key_domain d, workspace *w, size_t n, key_finish finish, bool publish)
{
    uint8_t *tx = w->tx;
    if (n < INTENT || memcmp(tx, "SKTX", 4)) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    if (tx[4] != 1 || tx[6] < KEY_INITIAL || tx[6] > KEY_RESTORE) return STEADKEY_ERR_CRYPTO_OPERATION_UNSUPPORTED;
    if (tx[5] != d || tx[7] || steadkey_read_be32(tx + 8) != n || tx[70] || tx[71])
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    const uint64_t generation = steadkey_read_be64(tx + 28);
    const size_t old_len = steadkey_read_be16(tx + 68);
    state *target = &w->target;
    steadkey_result rc = parse(d, tx + INTENT, n - INTENT, false, target);
    if (rc) return rc;
    if (generation == UINT64_MAX || target->generation != generation + 1 ||
        (tx[6] == KEY_INITIAL) != !old_len || (!old_len && generation) ||
        (tx[6] == KEY_UPGRADE && generation)) return STEADKEY_ERR_RECORD_BINDING_MISMATCH;
    bool bound = !old_len && w->missing[0] && w->missing[1];
    for (unsigned i = 0; i < 2; ++i) {
        state *s = &w->source[i];
        if (!s->bytes) continue;
        if (!same(s, target)) {
            uint8_t digest[32];
            rc = steadkey_sha256(s->bytes, s->length, digest);
            if (rc) return rc;
            if (s->length != old_len || s->generation != generation || mbedtls_ct_memcmp(digest, tx + 36, 32) ||
                area(d, s->credential) != target->bytes[13] ||
                (tx[6] != KEY_CHANGE && mbedtls_ct_memcmp(s->credential, target->credential, credential_size(d))) ||
                (generation && (tx[6] == KEY_RESTORE) == !memcmp(s->id, target->id, 16)))
                return STEADKEY_ERR_RECORD_BINDING_MISMATCH;
        }
        bound = true;
    }
    if (!bound) return STEADKEY_ERR_RECORD_BINDING_MISMATCH;
    bool released = false;
    for (;;) {
        rc = publish ? put(d, JOURNAL, tx, n, w) : STEADKEY_OK;
        if (!rc) publish = false;
        for (int i = 1; !rc && i >= 0; --i) {
            if (same(&w->source[i], target)) continue;
            rc = put(d, PRIMARY + i, target->bytes, target->length, w);
            if (!rc) w->source[i] = *target;
        }
        if (!rc && tx[6] == KEY_CHANGE && finish) rc = finish();
        if (!rc) rc = drop(d, JOURNAL);
        if (rc != STEADKEY_ERR_NO_SPACE || released) break;
        if (tx[6] != KEY_CHANGE && !(d == KEY_OATH && tx[6] == KEY_INITIAL && target->credential[1])) break;
        if (vault_delete_item(STATE(RESERVE_NAME)) != STEADKEY_OK) break;
        released = true;
    }
    if (released && !rc && !write_reserve(24 * 1024)) (void)write_reserve(16 * 1024);
    return rc;
}

steadkey_result key_state_resume(key_domain d, key_finish finish)
{
    workspace *w = calloc(1, sizeof(*w));
    if (!w) return STEADKEY_ERR_NO_MEMORY;
    size_t n;
    steadkey_result rc = io(d, JOURNAL, w->tx, &n, NULL, 0);
    if (!rc) rc = load(d, w, true);
    if (!rc) rc = commit_transaction(d, w, n, finish, false);
    release(w);
    return rc;
}

static steadkey_result publish(key_domain d, key_operation op, const uint8_t *c, const uint8_t kek[32],
    vault_item_key *dek, key_finish finish, workspace *w)
{
    state *old = active(w), *target = &w->target;
    uint8_t *tx = w->tx;
    if (old->bytes && area(d, old->credential) != area(d, c)) return STEADKEY_ERR_RECORD_BINDING_MISMATCH;
    if (old->bytes && op != KEY_CHANGE && mbedtls_ct_memcmp(old->credential, c, credential_size(d)))
        return STEADKEY_ERR_RECORD_BINDING_MISMATCH;
    steadkey_result rc = prepare(d, tx + INTENT, old, c, target);
    if (rc) return rc;
    if (op == KEY_INITIAL || op == KEY_RESTORE) rc = RANDOM_ARRAY(dek->bytes);
    if (!rc && (!old->generation || op == KEY_RESTORE)) rc = random_bytes(target->id, 16);
    if (!rc) rc = envelope(target, kek, dek, true);
    if (rc) return rc;
    memcpy(tx, "SKTX", 4);
    tx[4] = 1;
    tx[5] = d;
    tx[6] = op;
    const size_t n = INTENT + target->length;
    steadkey_write_be32(tx + 8, n);
    rc = random_bytes(tx + 12, 16);
    steadkey_write_be64(tx + 28, old->generation);
    if (!rc && old->length) rc = steadkey_sha256(old->bytes, old->length, tx + 36);
    steadkey_write_be16(tx + 68, old->length);
    if (rc) return rc;
    return commit_transaction(d, w, n, finish, true);
}

steadkey_result key_state_commit(key_domain d, key_operation op, const uint8_t *c, const uint8_t kek[32],
    vault_item_key *dek, key_finish finish)
{
    workspace *w = calloc(1, sizeof(*w));
    if (!w) return STEADKEY_ERR_NO_MEMORY;
    steadkey_result rc = load(d, w, false);
    if (w->backup_corrupt) rc = STEADKEY_ERR_DATA_CORRUPT;
    if (op == KEY_INITIAL) {
        if (!rc) rc = STEADKEY_ERR_ALREADY_EXISTS;
        else if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) rc = STEADKEY_OK;
    }
    if (!rc) rc = publish(d, op, c, kek, dek, finish, w);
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
    steadkey_result rc = load(d, w, false);
    state *s = active(w);
    if (!rc && mbedtls_ct_memcmp(c, s->credential, credential_size(d))) rc = STEADKEY_ERR_RECORD_BINDING_MISMATCH;
    if (!rc && s->generation) {
        rc = envelope(s, kek, dek, false);
        /* The verified copy is committed. Repair is optional and retried on the next writable open. */
        if (!rc && writable && !w->backup_corrupt && (!w->source[0].bytes || !w->source[1].bytes))
            (void)put(d, w->source[0].bytes ? SECONDARY : PRIMARY, s->bytes, s->length, w);
    } else if (!rc) {
        if (legacy_key) rc = legacy_key(c, dek);
        if (!rc && writable) rc = publish(d, KEY_UPGRADE, c, kek, dek, NULL, w);
    }
    if (rc) mbedtls_platform_zeroize(dek, sizeof(*dek));
    release(w);
    return rc;
}
