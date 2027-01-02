#include "auth/piv_presence.h"
#include "auth/card_pin_sessions.h"
#include "hal/platform_wait.h"
#include "auth/usb_card_presence.h"
#include "hal/platform_runtime.h"
#include "input/local_buttons.h"
#include "usecase/piv.h"
#include "mbedtls/platform_util.h"

static bool touch_valid(uint32_t epoch)
{
    return epoch == steadkey_piv_session_epoch() && usb_ccid_card_active();
}

static bool confirm_touch(void)
{
    return usb_card_confirm_touch(INT64_C(15000000), touch_valid, steadkey_piv_session_epoch());
}

bool steadkey_piv_authorize_key_use(uint8_t pin_policy, uint8_t touch_policy)
{
    bool admitted = true;
    if ((pin_policy == STEADKEY_PIV_PIN_ONCE && !steadkey_piv_pin_granted(false)) ||
        (pin_policy == STEADKEY_PIV_PIN_ALWAYS && !steadkey_piv_pin_granted(true))) {
        admitted = false;
    } else if (touch_policy == STEADKEY_PIV_TOUCH_ALWAYS) {
        admitted = confirm_touch();
    } else if (touch_policy == STEADKEY_PIV_TOUCH_CACHED && !steadkey_piv_touch_cached(platform_time_us())) {
        admitted = confirm_touch();
        if (admitted) steadkey_piv_cache_touch(platform_time_us());
    }
    steadkey_piv_consume_fresh_pin();
    return admitted;
}

bool steadkey_piv_management_touch_available(void)
{
    return local_buttons_confirmation_available() && usb_ccid_card_active() && !platform_link_reset_pending();
}

static bool confirm_management(void)
{
    const uint32_t epoch = steadkey_piv_session_epoch();
    return steadkey_piv_management_touch_available() &&
        usb_card_confirm_touch(INT64_C(15000000), touch_valid, epoch) &&
        touch_valid(epoch) && !platform_link_reset_pending();
}

steadkey_result steadkey_piv_authenticate_management(uint8_t algorithm, bool begin, const uint8_t *proof,
    const uint8_t *challenge, uint8_t response[16])
{
    uint8_t key[32] = {0};
    size_t length = 0;
    uint8_t policy = 0;
    steadkey_result rc = steadkey_piv_read_management_key(algorithm, key, &length, &policy);
    if (rc == STEADKEY_OK && policy == STEADKEY_PIV_TOUCH_ALWAYS && !steadkey_piv_management_touch_available())
        rc = STEADKEY_ERR_ACCESS_DENIED;
    if (rc == STEADKEY_OK) {
        if (begin) {
            if (!steadkey_piv_issue_witness(key, length, response))
                rc = STEADKEY_ERR_PIV_WITNESS_COMPUTATION_FAILED;
        } else {
            rc = steadkey_piv_finish_witness(proof, challenge, key, length, response,
                policy == STEADKEY_PIV_TOUCH_ALWAYS ? confirm_management : NULL);
        }
    }
    if (rc != STEADKEY_OK) steadkey_piv_admin_revoke();
    mbedtls_platform_zeroize(key, sizeof(key));
    return rc;
}
