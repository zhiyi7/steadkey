#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "steadkey_errors.h"

/* Settings record and management wire format share this versioned layout.
 * A bit in the mask selects an override; otherwise the build default applies. */
enum { USB_IDENTITY_NUMBERS = 5, USB_IDENTITY_STRINGS = 5, USB_IDENTITY_STRING_BYTES = 32,
    USB_IDENTITY_BYTES = 3 + USB_IDENTITY_NUMBERS * 2 + USB_IDENTITY_STRINGS * USB_IDENTITY_STRING_BYTES,
    USB_IDENTITY_MANAGEMENT_VID = 0x1209, USB_IDENTITY_MANAGEMENT_PID = 0x0004 };

typedef struct {
    uint16_t vid, pid_fido, pid_fido_ccid, pid_otp_fido_ccid, bcd_device;
    char manufacturer[USB_IDENTITY_STRING_BYTES], product_fido[USB_IDENTITY_STRING_BYTES],
        product_fido_ccid[USB_IDENTITY_STRING_BYTES], product_otp_fido_ccid[USB_IDENTITY_STRING_BYTES],
        ccid_fixture_name[USB_IDENTITY_STRING_BYTES];
} steadkey_usb_identity;

/* Pure decoding, used for both persistent records and untrusted requests. */
bool steadkey_usb_identity_merge(const steadkey_usb_identity *defaults, const uint8_t *data,
    size_t length, steadkey_usb_identity *out);
#ifdef STEADKEY_USB_WEB
void steadkey_usb_identity_load(void);
const steadkey_usb_identity *steadkey_usb_identity_active(void);
void steadkey_usb_identity_read(uint8_t defaults[USB_IDENTITY_BYTES], uint8_t overrides[USB_IDENTITY_BYTES]);
steadkey_result steadkey_usb_identity_write(const uint8_t *data, size_t length);
#endif
