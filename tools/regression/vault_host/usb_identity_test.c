#include "usecase/usb_identity.h"
#include "record/settings_record.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static uint8_t saved[USB_IDENTITY_BYTES];
static bool exists, io_fail;
static unsigned reads;
steadkey_result settings_find_unique(const char *name, uint8_t *out, size_t capacity, size_t *length)
{
    assert(!strcmp(name, "usb_identity") && capacity >= sizeof(saved));
    ++reads;
    if (!exists) return STEADKEY_ERR_SETTINGS_KEY_NOT_FOUND;
    if (io_fail) return STEADKEY_ERR_IO_FAILURE;
    memcpy(out, saved, sizeof(saved)); *length = sizeof(saved);
    return STEADKEY_OK;
}
steadkey_result settings_upsert(const char *name, const uint8_t *data, size_t length)
{
    assert(!strcmp(name, "usb_identity") && length == sizeof(saved));
    if (io_fail) return STEADKEY_ERR_IO_FAILURE;
    exists = true; memcpy(saved, data, length); return STEADKEY_OK;
}
steadkey_result settings_delete(const char *name)
{
    assert(!strcmp(name, "usb_identity"));
    if (!exists) return STEADKEY_ERR_SETTINGS_KEY_NOT_FOUND;
    exists = false; memset(saved, 0, sizeof(saved)); return STEADKEY_OK;
}

int main(void)
{
    const steadkey_usb_identity test_defaults = { 0x1209, 3, 0x0100, "Test", "Test Composite" };
    uint8_t record[USB_IDENTITY_BYTES] = {1}, defaults[USB_IDENTITY_BYTES], overrides[USB_IDENTITY_BYTES];
    steadkey_usb_identity merged;
    assert(sizeof(record) == 72);
    assert(steadkey_usb_identity_merge(&test_defaults, record, sizeof(record), &merged));
    assert(merged.vid == test_defaults.vid && merged.pid == test_defaults.pid && !strcmp(merged.product, test_defaults.product));
    record[1] = 1 << 3; memcpy(record + 8, "Board Test", 11);
    assert(steadkey_usb_identity_merge(&test_defaults, record, sizeof(record), &merged));
    assert(!strcmp(merged.manufacturer, "Board Test") && !strcmp(merged.product, test_defaults.product));
    record[1] |= 1 << 5; assert(!steadkey_usb_identity_merge(&test_defaults, record, sizeof(record), &merged));
    record[1] = 1 << 3; record[8] = 0x7f; assert(!steadkey_usb_identity_merge(&test_defaults, record, sizeof(record), &merged));
    memset(record, 0, sizeof(record)); record[0] = 1;
    record[1] = 1 << 1; record[4] = 4; assert(!steadkey_usb_identity_merge(&test_defaults, record, sizeof(record), &merged));
    record[4] = 1; assert(steadkey_usb_identity_merge(&test_defaults, record, sizeof(record), &merged));
    assert(merged.pid == 1); /* Only the active profile is part of runtime settings. */
    record[1] = 1 << 2; record[4] = 0; record[6] = 0xfa;
    assert(!steadkey_usb_identity_merge(&test_defaults, record, sizeof(record), &merged));
    assert(!steadkey_usb_identity_merge(&test_defaults, record, sizeof(record)-1, &merged));
    record[1] = 0; record[6] = 0; record[40] = 'x';
    assert(!steadkey_usb_identity_merge(&test_defaults, record, sizeof(record), &merged));
    uint8_t obsolete[173] = {1};
    assert(!steadkey_usb_identity_merge(&test_defaults, obsolete, sizeof(obsolete), &merged));

    steadkey_usb_identity_load();
    const steadkey_usb_identity initial = *steadkey_usb_identity_active();
    steadkey_usb_identity_read(defaults, overrides);
    assert(overrides[0] == 1 && overrides[1] == 0 && defaults[0] == 1 && defaults[1] == 31);
    memset(record, 0, sizeof(record)); record[0] = 1; record[1] = 1 << 3;
    memcpy(record + 8, "Board Test", 11);
    assert(steadkey_usb_identity_write(record, sizeof(record)) == STEADKEY_OK);
    assert(!strcmp(steadkey_usb_identity_active()->manufacturer, initial.manufacturer));
    steadkey_usb_identity_read(defaults, overrides);
    assert(!memcmp(record, overrides, sizeof(record)));
    steadkey_usb_identity_load();
    unsigned before = reads;
    assert(!strcmp(steadkey_usb_identity_active()->manufacturer, "Board Test"));
    assert(steadkey_usb_identity_active()->vid == initial.vid && reads == before);
    saved[0] = 99; steadkey_usb_identity_load();
    assert(!strcmp(steadkey_usb_identity_active()->manufacturer, initial.manufacturer));
    assert(steadkey_usb_identity_write(record, sizeof(record)) == STEADKEY_OK);
    io_fail = true; steadkey_usb_identity_load(); io_fail = false;
    assert(!strcmp(steadkey_usb_identity_active()->manufacturer, initial.manufacturer));
    memset(record, 0, sizeof(record)); record[0] = 1;
    assert(steadkey_usb_identity_write(record, sizeof(record)) == STEADKEY_OK && !exists);
    assert(steadkey_usb_identity_write(record, sizeof(record)) == STEADKEY_OK && !exists);
    steadkey_usb_identity_load();
    assert(!strcmp(steadkey_usb_identity_active()->manufacturer, initial.manufacturer));
    puts("PASS USB identity optional fields, validation, durable save, reboot-only apply, corrupt fallback and reset");
}
