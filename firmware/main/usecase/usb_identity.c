#include "usecase/usb_identity.h"
#include <string.h>

/* Offsets are explicit rather than serializing the platform's C struct. */
enum { VERSION = 1, ALL_FIELDS = (1 << (USB_IDENTITY_NUMBERS + USB_IDENTITY_STRINGS)) - 1,
    NUMBER_OFFSET = 3, STRING_OFFSET = NUMBER_OFFSET + USB_IDENTITY_NUMBERS * 2 };

static bool valid_text(const uint8_t *value)
{
    size_t i = 0;
    for (; i < USB_IDENTITY_STRING_BYTES && value[i]; ++i)
        if (value[i] < 0x20 || value[i] > 0x7e) return false;
    if (!i || i == USB_IDENTITY_STRING_BYTES) return false;
    for (; i < USB_IDENTITY_STRING_BYTES; ++i)
        if (value[i]) return false;
    return true;
}

static bool valid_bcd(uint16_t value)
{
    for (unsigned i = 0; i < 4; ++i, value >>= 4)
        if ((value & 15) > 9) return false;
    return true;
}

static uint16_t read16(const uint8_t *data) { return (uint16_t)(data[0] | (data[1] << 8)); }

bool steadkey_usb_identity_merge(const steadkey_usb_identity *defaults, const uint8_t *data,
    size_t length, steadkey_usb_identity *out)
{
    if (!defaults || !data || !out || length != USB_IDENTITY_BYTES || data[0] != VERSION) return false;
    const uint16_t mask = read16(data + 1);
    if (mask & ~ALL_FIELDS) return false;
    steadkey_usb_identity merged = *defaults;
    uint16_t *numbers[] = { &merged.vid, &merged.pid_fido, &merged.pid_fido_ccid,
        &merged.pid_otp_fido_ccid, &merged.bcd_device };
    char *strings[] = { merged.manufacturer, merged.product_fido, merged.product_fido_ccid,
        merged.product_otp_fido_ccid, merged.ccid_fixture_name };
    for (unsigned i = 0; i < USB_IDENTITY_NUMBERS; ++i) {
        if (!(mask & (1u << i))) continue;
        const uint16_t value = read16(data + NUMBER_OFFSET + i * 2);
        if (i == USB_IDENTITY_NUMBERS - 1 ? !valid_bcd(value) : value == 0 || value == UINT16_MAX)
            return false;
        *numbers[i] = value;
    }
    for (unsigned i = 0; i < USB_IDENTITY_STRINGS; ++i) {
        if (!(mask & (1u << (USB_IDENTITY_NUMBERS + i)))) continue;
        const uint8_t *value = data + STRING_OFFSET + USB_IDENTITY_STRING_BYTES * i;
        if (!valid_text(value)) return false;
        memcpy(strings[i], value, USB_IDENTITY_STRING_BYTES);
    }
    if (merged.vid == USB_IDENTITY_MANAGEMENT_VID && (merged.pid_fido == USB_IDENTITY_MANAGEMENT_PID ||
        merged.pid_fido_ccid == USB_IDENTITY_MANAGEMENT_PID || merged.pid_otp_fido_ccid == USB_IDENTITY_MANAGEMENT_PID))
        return false;
    /* Effective profiles must be distinct to avoid host descriptor caching conflicts. */
    if (merged.pid_fido == merged.pid_fido_ccid || merged.pid_fido == merged.pid_otp_fido_ccid ||
        merged.pid_fido_ccid == merged.pid_otp_fido_ccid) return false;
    *out = merged;
    return true;
}

#ifdef STEADKEY_USB_WEB
#include "record/settings_record.h"
#include "steadkey_usb_identity.generated.h"

#define DEFAULT_IDENTITY { STEADKEY_USB_VID, STEADKEY_USB_PID_FIDO, STEADKEY_USB_PID_FIDO_CCID, \
    STEADKEY_USB_PID_OTP_FIDO_CCID, STEADKEY_USB_BCD_DEVICE, STEADKEY_USB_MANUFACTURER, \
    STEADKEY_USB_PRODUCT_FIDO, STEADKEY_USB_PRODUCT_FIDO_CCID, STEADKEY_USB_PRODUCT_OTP_FIDO_CCID, \
    STEADKEY_USB_CCID_FIXTURE_NAME }
static const steadkey_usb_identity compiled = DEFAULT_IDENTITY;
static steadkey_usb_identity active = DEFAULT_IDENTITY;
static const char settings_key[] = "usb_identity";

static void write16(uint8_t *data, uint16_t value) { data[0] = value & 255; data[1] = value >> 8; }

static void encode_defaults(uint8_t *data)
{
    memset(data, 0, USB_IDENTITY_BYTES);
    data[0] = VERSION;
    write16(data + 1, ALL_FIELDS);
    const uint16_t numbers[] = { compiled.vid, compiled.pid_fido, compiled.pid_fido_ccid,
        compiled.pid_otp_fido_ccid, compiled.bcd_device };
    const char *strings[] = { compiled.manufacturer, compiled.product_fido, compiled.product_fido_ccid,
        compiled.product_otp_fido_ccid, compiled.ccid_fixture_name };
    for (unsigned i = 0; i < USB_IDENTITY_NUMBERS; ++i) write16(data + NUMBER_OFFSET + i * 2, numbers[i]);
    for (unsigned i = 0; i < USB_IDENTITY_STRINGS; ++i)
        memcpy(data + STRING_OFFSET + USB_IDENTITY_STRING_BYTES * i, strings[i], USB_IDENTITY_STRING_BYTES);
}

static bool read_override(uint8_t data[USB_IDENTITY_BYTES], steadkey_usb_identity *merged)
{
    size_t length = 0;
    if (settings_find_unique(settings_key, data, USB_IDENTITY_BYTES, &length) == STEADKEY_OK &&
        steadkey_usb_identity_merge(&compiled, data, length, merged)) return true;
    memset(data, 0, USB_IDENTITY_BYTES);
    data[0] = VERSION;
    return false;
}

void steadkey_usb_identity_load(void)
{
    uint8_t data[USB_IDENTITY_BYTES];
    active = compiled;
    (void)read_override(data, &active);
}

const steadkey_usb_identity *steadkey_usb_identity_active(void) { return &active; }

void steadkey_usb_identity_read(uint8_t defaults[USB_IDENTITY_BYTES], uint8_t overrides[USB_IDENTITY_BYTES])
{
    steadkey_usb_identity merged;
    encode_defaults(defaults);
    (void)read_override(overrides, &merged);
}

steadkey_result steadkey_usb_identity_write(const uint8_t *data, size_t length)
{
    steadkey_usb_identity merged;
    if (!steadkey_usb_identity_merge(&compiled, data, length, &merged)) return STEADKEY_ERR_INVALID_ARGUMENT;
    if (!read16(data + 1)) {
        const steadkey_result rc = settings_delete(settings_key);
        return rc == STEADKEY_ERR_SETTINGS_KEY_NOT_FOUND ? STEADKEY_OK : rc;
    }
    return settings_upsert(settings_key, data, length);
}
#endif
