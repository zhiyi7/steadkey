/* PIV APDU/Use Case/Record contract. RSA and P-384 use the production provider. */
#include "card_vectors.h"
#include "protocol/card_key_wire.h"
#include "protocol/piv_apdu.h"
#include "auth/card_pin_sessions.h"
#include "hal/crypto.h"
#include "hal/vault_storage.h"
#include "hal/vault_storage_private.h"
#include "hal/random.h"
#include "record/record_utils.h"
#include "record/piv_record.h"
#include "usecase/piv.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

bool steadkey_runtime_read_only(void) { return false; }
bool steadkey_device_backup_active(int64_t now) { (void)now; return false; }

static struct { char name[22]; uint8_t data[2560]; size_t size; } rows[16];
static const char *fail_write, *fail_remove, *fail_before_commit;
static int locate(const char *path) {
    for (int i = 0; i < 16; ++i) if (!strcmp(path, rows[i].name)) return i;
    return -1;
}
steadkey_result vault_item_exists(const char *path)
{ return locate(path) < 0 ? STEADKEY_ERR_VAULT_ITEM_NOT_FOUND : STEADKEY_OK; }
steadkey_result vault_read_item(const char *p, const vault_item_key *k, uint8_t *out, size_t c, size_t *n)
{
    assert(k->bytes[0] == 42);
    int i = locate(p);
    if (i < 0) return STEADKEY_ERR_VAULT_ITEM_NOT_FOUND;
    *n = rows[i].size;
    if (c < *n) return STEADKEY_ERR_BUFFER_TOO_SMALL;
    memcpy(out, rows[i].data, *n);
    return STEADKEY_OK;
}
steadkey_result vault_read_item_limited(const char *path, const vault_item_key *key,
    uint8_t *out, size_t capacity, size_t limit, size_t *length)
{
    const steadkey_result rc = vault_read_item(path, key, out, capacity, length);
    if ((rc == STEADKEY_OK || rc == STEADKEY_ERR_BUFFER_TOO_SMALL) && *length > limit) {
        *length = 0;
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    }
    return rc;
}

steadkey_result vault_write_item(const char *p, const vault_item_key *k, const uint8_t *in, size_t n)
{
    assert(k->bytes[0] == 42 && n <= sizeof(rows[0].data));
    if (fail_before_commit && !strcmp(p, fail_before_commit)) return STEADKEY_ERR_IO_FAILURE;
    int i = locate(p);
    if (i < 0) for (int j = 0; j < 16; ++j) if (!rows[j].name[0]) { i = j; break; }
    assert(i >= 0);
    strcpy(rows[i].name, p);
    memcpy(rows[i].data, in, n); rows[i].size = n;
    if (fail_write && !strcmp(p, fail_write)) return STEADKEY_ERR_IO_FAILURE;
    return STEADKEY_OK;
}
steadkey_result vault_delete_item(const char *path)
{
    if (fail_remove && !strcmp(path, fail_remove)) return STEADKEY_ERR_IO_FAILURE;
    int i = locate(path);
    if (i < 0) return STEADKEY_ERR_VAULT_ITEM_NOT_FOUND;
    memset(rows + i, 0, sizeof(rows[i])); return STEADKEY_OK;
}
steadkey_result vault_delete_namespace(const char *path) { assert(!strcmp(path,"piv")); return STEADKEY_OK; }
steadkey_result record_prepare_root_key(steadkey_scope scope, const char *name, vault_item_key *key)
{ assert(scope == STEADKEY_SCOPE_PIV && !name); key->bytes[0] = 42; return STEADKEY_OK; }
steadkey_result record_read_exact(const char *p, const vault_item_key *k, uint8_t *wire, size_t n, steadkey_result missing)
{
    size_t got = 0;
    steadkey_result rc = vault_read_item(p, k, wire, n, &got);
    return rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? missing : rc == STEADKEY_OK && got != n ? STEADKEY_ERR_RECORD_FORMAT_INVALID : rc;
}
steadkey_result record_next_filename(const char *path, vault_namespace_cursor *cursor, vault_item_filename *out)
{
    assert(!strcmp(path,"piv"));
    for (int i = cursor->batch_at; i < 16; ++i)
        if (!strncmp(rows[i].name,"piv/",4)) {
            cursor->batch_at = i + 1;
            strcpy(out->text, rows[i].name+4);
            return STEADKEY_OK;
        }
    return STEADKEY_CURSOR_END;
}
steadkey_result random_bytes(void *out, size_t n) { memset(out, 0x55, n); return STEADKEY_OK; }
int64_t platform_time_us(void) { return 1; }
uint32_t usb_device_serial(void) { return 0x01020304; }
static enum { CONFIRM, TIMEOUT, DISCONNECT, RESELECT, LINK_RESET } action;
static bool capable = true, connected = true, pending;
static unsigned touches;
bool local_buttons_confirmation_available(void) { return capable; }
bool usb_ccid_card_active(void) { return connected; }
bool platform_link_reset_pending(void) { return pending; }
bool usb_card_confirm_touch(int64_t timeout, bool (*valid)(uint32_t), uint32_t epoch)
{
    assert(timeout == INT64_C(15000000) && valid(epoch));
    ++touches;
    if (action == RESELECT) steadkey_piv_session_reset();
    if (action == DISCONNECT) connected = false;
    if (action == LINK_RESET) pending = true;
    return action != TIMEOUT; /* Deliberately allow late success after cancellation. */
}
steadkey_result steadkey_aes_block(const uint8_t *k, size_t l, const uint8_t in[16], uint8_t out[16])
{ assert(k && l); memcpy(out, in, 16); return STEADKEY_OK; }
steadkey_result steadkey_p256_generate(uint8_t scalar[32], uint8_t key[65])
{ memset(scalar,1,32); memset(key,4,65); return STEADKEY_OK; }
steadkey_result steadkey_p256_key_import(steadkey_p256_key *k, steadkey_p256_usage use, const uint8_t *input, size_t n)
{ assert(input && n == 32); k->opaque = (uint64_t)use+1; return STEADKEY_OK; }
steadkey_result steadkey_p256_key_public(const steadkey_p256_key *key, uint8_t out[65])
{ assert(key->opaque); memset(out,4,65); return STEADKEY_OK; }
void steadkey_p256_key_clear(steadkey_p256_key *k) { k->opaque = 0; }
steadkey_result steadkey_p256_key_sign_hash(const steadkey_p256_key *key, const uint8_t d[32], uint8_t out[64])
{ assert(key->opaque && d); memset(out,1,64); return STEADKEY_OK; }
steadkey_result steadkey_p256_key_sign_message(const steadkey_p256_key *key, const uint8_t *m, size_t n, uint8_t out[64])
{ assert(key->opaque && m && n); memset(out,3,64); return STEADKEY_OK; }
steadkey_result steadkey_p256_key_agree(const steadkey_p256_key *key, const uint8_t p[65], uint8_t out[32])
{ assert(key->opaque && p[0] == 4); memset(out,2,32); return STEADKEY_OK; }
steadkey_result steadkey_ed25519_generate(uint8_t seed[32], uint8_t pub[32])
{ memset(seed, 0x11, 32); memset(pub, 0x22, 32); return STEADKEY_OK; }
steadkey_result steadkey_ed25519_public_key(const uint8_t seed[32], uint8_t pub[32])
{ (void)seed; memset(pub, 0x22, 32); return STEADKEY_OK; }
steadkey_result steadkey_ed25519_sign(const uint8_t seed[32], const uint8_t *m, size_t n, uint8_t sig[64])
{ (void)seed; (void)m; (void)n; memset(sig, 0x33, 64); return STEADKEY_OK; }
steadkey_result steadkey_x25519_generate(uint8_t scalar[32], uint8_t pub[32])
{ memset(scalar, 0x44, 32); memset(pub, 0x55, 32); return STEADKEY_OK; }
steadkey_result steadkey_x25519_public_key(const uint8_t scalar[32], uint8_t pub[32])
{ (void)scalar; memset(pub, 0x55, 32); return STEADKEY_OK; }
steadkey_result steadkey_x25519_agree(const uint8_t scalar[32], const uint8_t peer[32], uint8_t out[32])
{ (void)scalar; (void)peer; memset(out, 0x66, 32); return STEADKEY_OK; }
static uint8_t buffer[3200];
static size_t response_length;
static unsigned command(uint8_t ins,uint8_t p1,uint8_t p2,const uint8_t *data,size_t length)
{
    const smartcard_apdu req = {.command=ins,.p1=p1,.p2=p2,.data=data,.length=length};
    size_t n = usb_ccid_piv_apdu(&req, buffer, sizeof(buffer));
    assert(n >= 2);
    response_length = n - 2;
    return (unsigned)buffer[n-2] << 8 | buffer[n-1];
}
static void check_select(void)
{
    const uint8_t aid[] = {0xa0,0,0,3,8,0,0,0x10,0,1,0};
    const uint8_t expected[] = {0x61,0x11,0x4f,6,0,0,0x10,0,1,0,0x79,7,0x4f,5,0xa0,0,0,3,8,0x90,0};
    assert(usb_ccid_piv_matches(aid, 5) && usb_ccid_piv_matches(aid, sizeof(aid)));
    assert(!usb_ccid_piv_matches(aid, 4) && !usb_ccid_piv_matches(aid, sizeof(aid)+1));
    smartcard_apdu req = {.command=0xa4, .p1=4, .data=aid, .length=sizeof(aid)};
    assert(usb_ccid_piv_apdu(&req, buffer, sizeof(expected)) == sizeof(expected));
    assert(!memcmp(buffer, expected, sizeof(expected)));
    assert(usb_ccid_piv_apdu(&req, buffer, sizeof(expected)-1) == 2 && buffer[0] == 0x67 && !buffer[1]);
    assert(command(0xa4,4,0x0c,aid,5) == 0x9000 && !response_length);
    assert(command(0xa4,4,1,aid,5) == 0x6a86 && !response_length);
    assert(command(0xa4,0,0,aid,5) == 0x6a86 && !response_length);
}

static void check_management_metadata(uint8_t algorithm, uint8_t policy, bool factory)
{
    const uint8_t expected[] = {1,1,algorithm,2,2,0,policy,5,1,factory};
    assert(command(0xf7,0,0x9b,NULL,0) == 0x9000 && response_length == sizeof(expected));
    assert(!memcmp(buffer, expected, sizeof(expected)));
}

static void check_management_touch(void)
{
    const uint8_t begin[] = {0x7c,2,0x80,0};
    uint8_t finish[38] = {0x7c,36,0x80,16,[20]=0x81,[21]=16};
    const uint8_t first[19] = {8,0x9b,16,42}, second[27] = {10,0x9b,24,43};
    check_management_metadata(10,1,true);
    assert(command(0xff,255,254,first,sizeof(first)) == 0x6982);
    assert(command(0x87,10,0x9b,begin,sizeof(begin)) == 0x9000);
    memcpy(finish+4, buffer+4, 16);
    assert(command(0x87,10,0x9b,finish,sizeof(finish)) == 0x9000 && !touches);
    assert(command(0xff,254,254,first,sizeof(first)) == 0x6a86);
    assert(command(0xff,255,253,first,sizeof(first)) == 0x6a86);
    assert(command(0xff,255,254,first,sizeof(first)-1) == 0x6a80);
    capable = false;
    assert(command(0xff,255,254,first,sizeof(first)) == 0x6985);
    check_management_metadata(10,1,true);
    capable = true;
    assert(command(0xff,255,254,first,sizeof(first)) == 0x9000);
    usb_ccid_piv_reset();
    assert(!steadkey_piv_admin_granted());
    check_management_metadata(8,2,false);
    int state = locate("state/piv_state");
    assert(state >= 0 && rows[state].size == 57 && rows[state].data[0] == 3);
    rows[state].size = 56;
    assert(command(0xf7,0,0x9b,NULL,0) == 0x6581);
    rows[state].size = 57;
    rows[state].data[56] = 3;
    assert(command(0xf7,0,0x9b,NULL,0) == 0x6581);
    assert(command(0x87,8,0x9b,begin,sizeof(begin)) == 0x6581);
    rows[state].data[56] = 2;
    capable = false;
    assert(command(0x87,8,0x9b,begin,sizeof(begin)) == 0x6982);
    capable = true;
    assert(command(0x87,8,0x9b,begin,sizeof(begin)) == 0x9000);
    const smartcard_apdu short_reply = {.command=0x87, .p1=8, .p2=0x9b, .data=finish,
        .length=sizeof(finish), .le=19};
    assert(usb_ccid_piv_apdu(&short_reply, buffer, sizeof(buffer)) == 2 && buffer[0] == 0x67);
    assert(command(0x87,8,0x9b,finish,sizeof(finish)) == 0x6982);
    assert(command(0x87,8,0x9b,begin,sizeof(begin)) == 0x9000);
    assert(command(0x87,10,0x9b,finish,sizeof(finish)) == 0x6a86);
    assert(command(0x87,8,0x9b,finish,sizeof(finish)) == 0x6982);
    assert(command(0x87,8,0x9b,begin,sizeof(begin)) == 0x9000);
    check_select();
    assert(command(0x87,8,0x9b,finish,sizeof(finish)) == 0x6982);
    assert(command(0x87,8,0x9b,begin,sizeof(begin)) == 0x9000);
    finish[4] ^= 1;
    assert(command(0x87,8,0x9b,finish,sizeof(finish)) == 0x6982 && !touches);
    finish[4] ^= 1;
    for (action = TIMEOUT; action <= LINK_RESET; ++action) {
        const unsigned before = touches;
        assert(command(0x87,8,0x9b,begin,sizeof(begin)) == 0x9000 && touches == before);
        assert(command(0x87,8,0x9b,finish,sizeof(finish)) == 0x6982 && !response_length);
        connected = true;
        pending = false;
        assert(command(0x87,8,0x9b,finish,sizeof(finish)) == 0x6982 && touches == before+1);
        assert(command(0xff,255,255,second,sizeof(second)) == 0x6982);
    }
    action = CONFIRM;
    for (unsigned i = 0; i < 2; ++i) {
        const unsigned before = touches;
        if (i) steadkey_piv_cache_touch(1);
        assert(command(0x87,8,0x9b,begin,sizeof(begin)) == 0x9000 && !steadkey_piv_admin_granted());
        assert(touches == before);
        assert(command(0x87,8,0x9b,finish,sizeof(finish)) == 0x9000 && touches == before+1);
        assert(steadkey_piv_touch_cached(1) == (i != 0));
    }
    uint8_t snapshot[57];
    memcpy(snapshot, rows[state].data, sizeof(snapshot));
    fail_before_commit = "state/piv_state";
    assert(command(0xff,255,255,second,sizeof(second)) == 0x6581 && !steadkey_piv_admin_granted());
    fail_before_commit = NULL;
    assert(!memcmp(snapshot, rows[state].data, sizeof(snapshot)));
    assert(command(0x87,8,0x9b,begin,sizeof(begin)) == 0x9000);
    assert(command(0x87,8,0x9b,finish,sizeof(finish)) == 0x9000);
    /* Even a post-commit error must never mix the two generations. */
    fail_write = "state/piv_state";
    assert(command(0xff,255,255,second,sizeof(second)) == 0x6581 && !steadkey_piv_admin_granted());
    fail_write = NULL;
    usb_ccid_piv_reset();
    check_management_metadata(10,1,false);
    assert(!memcmp(rows[state].data+22, second+3, 24));
    const unsigned before = touches;
    assert(command(0x87,10,0x9b,begin,sizeof(begin)) == 0x9000);
    assert(command(0x87,10,0x9b,finish,sizeof(finish)) == 0x9000 && touches == before);
    assert(command(0xff,255,254,second,sizeof(second)) == 0x9000);
    assert(command(0xff,255,255,second,sizeof(second)) == 0x9000);
    check_management_metadata(10,1,false);
    usb_ccid_piv_reset();
}

static void check_rsa_import_encoding(void)
{
    /* Exercise short CRT fields deterministically, independent of generated keys. */
    uint8_t data[] = {5,1,5, 1,1,1, 3,2,0x80,3, 2,1,2, 4,1,4};
    uint8_t scalar[5 * 128], expected[5 * 128] = {0}, pin, touch;
    smartcard_apdu req = {.p1=STEADKEY_PIV_RSA2048, .data=data, .length=sizeof(data)};
    for (unsigned i = 1; i <= 5; ++i) expected[i * 128 - 1] = i;
    expected[3 * 128 - 2] = 0x80;
    assert(piv_wire_decode_import(&req, scalar, &pin, &touch));
    assert(!memcmp(scalar, expected, sizeof(expected)));
    data[0] = 4;
    assert(!piv_wire_decode_import(&req, scalar, &pin, &touch));
    data[0] = 5;
    data[sizeof(data) - 2] = 0;
    --req.length;
    assert(!piv_wire_decode_import(&req, scalar, &pin, &touch));
}
int main(int argc, char **argv)
{
    check_rsa_import_encoding();
    check_management_touch();
    const uint8_t pin[8] = {'1','2','3','4','5','6',0xff,0xff}, bad[16] = {0};
    const uint8_t printed[] = {0x5c,3,0x5f,0xc1,9};
    assert(command(0xcb,0x3f,0xff,printed,sizeof(printed))==0x6982);
    assert(command(0x20,0,0x80,NULL,0)==0x63c3);
    assert(command(0x20,0,0x80,bad,8)==0x63c2);
    int state = locate("state/piv_state");
    assert(state >= 0 && rows[state].size == 57);
    rows[state].size = 56;
    rows[state].data[0] = 2;
    check_management_metadata(10,1,false);
    rows[state].size = 54;
    rows[state].data[0] = 1;
    piv_storage_state migrated;
    assert(piv_state_find_unique(&migrated) == STEADKEY_OK && migrated.pin_retries == 2 &&
           migrated.management_touch_policy == STEADKEY_PIV_TOUCH_NEVER &&
           migrated.pin_max_retries == 3 && migrated.puk_max_retries == 3 && !memcmp(migrated.pin, pin, 8));
    usb_ccid_piv_reset();
    assert(command(0x20,0,0x80,NULL,0)==0x63c2);
    assert(command(0x20,0,0x80,pin,8)==0x9000);

    assert(command(0xcb,0x3f,0xff,printed,sizeof(printed))==0x6a82);
    const uint8_t gen[]={0xac,3,0x80,1,0x11};
    const uint8_t begin[]={0x7c,2,0x80,0};
    uint8_t finish[38]={0x7c,36,0x80,16,[20]=0x81,[21]=16};
    assert(command(0x47,0,0x9c,gen,sizeof(gen))==0x6982);
    assert(command(0x87,0x0a,0x9b,begin,sizeof(begin))==0x9000);
    memcpy(finish+4, buffer+4,16);
    assert(command(0x87,0x0a,0x9b,NULL,0)==0x6982);
    assert(command(0x87,0x0a,0x9b,finish,sizeof(finish))==0x6982);
    assert(command(0x87,0x0a,0x9b,begin,sizeof(begin))==0x9000);
    memcpy(finish+4, buffer+4,16);
    assert(command(0x87,0x0a,0x9b,finish,sizeof(finish))==0x9000);
    if (argc == 2 && !strcmp(argv[1], "--vectors")) card_vectors(usb_ccid_piv_apdu);
    assert(command(0x47,0,0x9c,gen,sizeof(gen))==0x9000);
    assert(command(0xf7,0,0x9c,NULL,0)==0x9000);
    uint8_t sign[38]={0x7c,36,0x82,0,0x81,32};
    assert(command(0x87,0x11,0x9c,sign,sizeof(sign))==0x6982);
    assert(command(0x20,0,0x80,pin,8)==0x9000);
    assert(command(0x87,0x11,0x9c,sign,sizeof(sign))==0x9000);
    assert(command(0x87,0x11,0x9c,sign,sizeof(sign))==0x6982);

    assert(command(0x47,0,0x9d,gen,sizeof(gen))==0x9000);
    uint8_t reordered[38] = {0x7c,36,0x81,32,[36]=0x82};
    assert(command(0x87,0x11,0x9d,reordered,sizeof(reordered))==0x9000);
    assert(command(0x24,0,0x80,bad,16)==0x63c2);
    assert(command(0xcb,0x3f,0xff,printed,sizeof(printed))==0x6982);
    assert(command(0x20,0,0x80,pin,8)==0x9000);
    /* The stored object includes the outer 53 TLV. */
    uint8_t large[5 + 2561] = {0x5c,3,0x5f,0xc1,0x0b,0x53,0x82,0x09,0xfc};
    large[sizeof(large) - 2] = 0xaa;
    assert(command(0xdb,0x3f,0xff,large,sizeof(large)-1)==0x9000);
    large[8]++;
    assert(command(0xdb,0x3f,0xff,large,sizeof(large))==0x6a80);
    large[8]--;
    assert(command(0xcb,0x3f,0xff,large,5)==0x9000 && response_length == 2560 && !memcmp(buffer, large + 5, 2560));
    fail_write = "piv/cert82";
    assert(command(0xf6,0x82,0x9d,NULL,0)!=0x9000);
    fail_write = NULL;
    assert(locate("piv/key9d") >= 0 && locate("piv/key82") < 0 && locate("piv/cert82") < 0);
    fail_remove = "piv/key9d";
    assert(command(0xf6,0x82,0x9d,NULL,0)!=0x9000);
    assert(locate("piv/move") >= 0 && steadkey_piv_resume_move(false) != STEADKEY_OK);
    fail_remove = NULL;
    assert(steadkey_piv_resume_move(true) == STEADKEY_OK && locate("piv/move") < 0);
    assert(locate("piv/key9d") < 0 && locate("piv/key82") >= 0);
    assert(command(0xcb,0x3f,0xff,large,5)==0x6a82);
    const uint8_t retired[]={0x5c,3,0x5f,0xc1,0x0d};
    assert(command(0xcb,0x3f,0xff,retired,sizeof(retired))==0x9000 && response_length == 2560 && !memcmp(buffer, large + 5, 2560));
    const uint8_t clear_cert[]={0x5c,3,0x5f,0xc1,0x0d,0x53,0};
    assert(command(0xdb,0x3f,0xff,clear_cert,sizeof(clear_cert))==0x9000);
    assert(command(0xcb,0x3f,0xff,retired,sizeof(retired))==0x6a82 && locate("piv/key82") >= 0);
    assert(command(0xf6,0xff,0x82,NULL,0)==0x9000);

    assert(command(0xfb,0,0,NULL,0)==0x6982);
    for (unsigned i = 0; i < 3; ++i) {
       assert(command(0x20,0,0x80,bad,8)==0x63c2-i);
       assert(command(0x24,0,0x81,bad,16)==0x63c2-i);
    }
    assert(command(0xfb,0,0,NULL,0)==0x9000);
    assert(command(0xf7,0,0x9c,NULL,0)==0x6a88);
    assert(command(0x20,0,0x80,pin,8)==0x9000);

    /* Ed25519 / X25519 generation, auth, metadata, attestation 0xF9, SET PIN RETRIES 0xFA. */
    assert(command(0x87,0x0a,0x9b,begin,sizeof(begin))==0x9000);
    memcpy(finish+4, buffer+4, 16);
    assert(command(0x87,0x0a,0x9b,finish,sizeof(finish))==0x9000);
    const uint8_t gen_ed[] = {0xac, 3, 0x80, 1, 0xe0};
    const uint8_t gen_x[] = {0xac, 3, 0x80, 1, 0xe1};
    assert(command(0x47,0,0x9a,gen_ed,sizeof(gen_ed))==0x9000 && buffer[4]==32 && buffer[5]==0x22);
    assert(command(0xf7,0,0x9a,NULL,0)==0x9000 && buffer[2]==0xe0 && buffer[13]==32);
    const uint8_t sign_ed[10] = {0x7c, 8, 0x82, 0, 0x81, 4, 't','e','s','t'};
    assert(command(0x87,0xe0,0x9a,sign_ed,sizeof(sign_ed))==0x9000 && buffer[3]==64 && buffer[4]==0x33);
    assert(command(0x47,0,0x9d,gen_x,sizeof(gen_x))==0x9000 && buffer[4]==32 && buffer[5]==0x55);
    assert(command(0xf7,0,0x9d,NULL,0)==0x9000 && buffer[2]==0xe1 && buffer[13]==32);
    const uint8_t agree_x[38] = {0x7c, 36, 0x82, 0, 0x85, 32, 9};
    assert(command(0x87,0xe1,0x9d,agree_x,sizeof(agree_x))==0x9000 && buffer[3]==32 && buffer[4]==0x66);
    assert(command(0x87,0x11,0x9d,agree_x,sizeof(agree_x))==0x6a80);
    uint8_t imported[34] = {7, 32, 1};
    assert(command(0xfe,0xe0,0x9c,imported,sizeof(imported)) == 0x9000);
    assert(command(0xf9,0x9c,0,NULL,0) == 0x6982 && locate("piv/keyf9") < 0);
    assert(command(0xfe,0xe1,0x82,imported,sizeof(imported)) == 0x6a80);
    imported[0] = 8;
    assert(command(0xfe,0xe1,0x82,imported,sizeof(imported)) == 0x9000);
    assert(command(0xf9,0x82,0,NULL,0) == 0x6982);
    imported[1] = 31;
    assert(command(0xfe,0xe1,0x82,imported,33) == 0x6a80);
    imported[0] = 6;
    assert(command(0xfe,0xe0,0x9c,imported,33) == 0x6a80);
    assert(command(0xfe,0x11,0x9c,imported,33) == 0x9000);
    assert(command(0xf9,0x9c,0,NULL,0) == 0x6982);
    fail_write = "piv/certf9";
    assert(command(0xf9,0x9a,0,NULL,0) == 0x6581);
    fail_write = NULL;
    assert(locate("piv/keyf9") >= 0 && vault_delete_item("piv/certf9") == STEADKEY_OK);
    /* PIV Attestation (0xF9) generates 0xF9 cert lazily and returns a DER X.509 certificate. */
    assert(command(0xf9,0x9a,0,NULL,0)==0x9000 && buffer[0]==0x30);
    const uint8_t att_obj[] = {0x5c, 3, 0x5f, 0xff, 1};
    assert(command(0xcb,0x3f,0xff,att_obj,sizeof(att_obj))==0x9000 && buffer[0]==0x53);
    /* Reject a non-signing issuer before decoding the payload or replacing the identity. */
    const uint8_t x_import[34] = {8, 32, 1};
    const int issuer = locate("piv/keyf9"), cert_f9 = locate("piv/certf9");
    assert(issuer >= 0 && cert_f9 >= 0);
    uint8_t old_key[sizeof(rows[0].data)], old_cert[sizeof(rows[0].data)];
    const size_t key_len = rows[issuer].size, cert_len = rows[cert_f9].size;
    memcpy(old_key, rows[issuer].data, key_len);
    memcpy(old_cert, rows[cert_f9].data, cert_len);
    assert(command(0xfe,0xe1,0xf9,x_import,sizeof(x_import)) == 0x6a86);
    assert(command(0xfe,0xe1,0xf9,NULL,0) == 0x6a86);
    assert(steadkey_piv_import(0xf9,0xe1,0,0,x_import + 2,32) == STEADKEY_ERR_INVALID_ARGUMENT);
    assert(rows[issuer].size == key_len && !memcmp(old_key, rows[issuer].data, key_len));
    assert(rows[cert_f9].size == cert_len && !memcmp(old_cert, rows[cert_f9].data, cert_len));
    assert(command(0x87,0x11,0xf9,sign,sizeof(sign)) == 0x6a86);
    assert(command(0x87,0xe1,0xf9,agree_x,sizeof(agree_x)) == 0x6a86);
    assert(command(0xf6,0xff,0xf9,NULL,0) == 0x6a86);
    assert(command(0x47,0,0xf9,gen,sizeof(gen)) == 0x6a86);
    steadkey_piv_key_use denied;
    assert(steadkey_piv_prepare_key_use(0xf9,0x11,false,&denied) == STEADKEY_ERR_INVALID_ARGUMENT);
    assert(steadkey_piv_prepare_key_use(0xf9,0x11,true,&denied) == STEADKEY_ERR_INVALID_ARGUMENT);
    /* SET PIN RETRIES (0xFA): requires admin + PIN, updates max retries and resets PIN/PUK to defaults. */
    assert(command(0xfa,20,255,NULL,0) == 0x9000);
    assert(command(0x20,0,0x80,NULL,0) == 0x63cf);
    for (unsigned left = 19; left >= 15; --left)
        assert(command(0x20,0,0x80,bad,8) == 0x63cf);
    assert(command(0x20,0,0x80,bad,8) == 0x63ce);
    assert(command(0xf7,0,0x80,NULL,0) == 0x9000 && buffer[5] == 20 && buffer[6] == 14);
    assert(command(0x24,0,0x81,bad,16) == 0x63cf);
    assert(command(0xf7,0,0x81,NULL,0) == 0x9000 && buffer[5] == 255 && buffer[6] == 254);
    assert(command(0x20,0,0x80,pin,8) == 0x9000);
    assert(command(0xf7,0,0x80,NULL,0) == 0x9000 && buffer[5] == 20 && buffer[6] == 20);
    assert(command(0xfa,5,7,NULL,0)==0x9000);
    assert(command(0xf7,0,0x80,NULL,0)==0x9000 && buffer[5]==5 && buffer[6]==5);
    assert(command(0xf7,0,0x81,NULL,0)==0x9000 && buffer[5]==7 && buffer[6]==7);
    assert(command(0x20,0,0x80,bad,8)==0x63c4);
    assert(command(0x20,0,0x80,pin,8)==0x9000);
    const uint8_t reset_key[35] = {12,0x9b,32,44};
    assert(command(0xff,255,254,reset_key,sizeof(reset_key)) == 0x9000);
    for (unsigned i = 0; i < 5; ++i) assert(command(0x20,0,0x80,bad,8) == 0x63c4 - i);
    for (unsigned i = 0; i < 7; ++i) assert(command(0x24,0,0x81,bad,16) == 0x63c6 - i);
    check_management_metadata(12,2,false);
    assert(command(0xfb,0,0,NULL,0) == 0x9000);
    assert(!steadkey_piv_admin_granted());
    check_management_metadata(10,1,true);
    assert(locate("piv/keyf9") >= 0 && locate("piv/certf9") >= 0 && locate("piv/key9a") < 0);
    assert(piv_records_clear() == STEADKEY_OK && locate("piv/keyf9") < 0 && locate("piv/certf9") < 0);
    puts("PASS PIV APDU, typed Record, independent durable retries, Ed25519/X25519, attestation 0xF9, SET PIN RETRIES 0xFA, move/delete and reset");
}
