#include "hal/crypto_platform.h"
#include "entropy_retry.h"

#include "bootloader_random.h"
#include "esp_random.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sdkconfig.h"
#if CONFIG_BT_ENABLED
#include "esp_bt.h"
#endif
#include "soc/apb_saradc_reg.h"
#include "soc/soc.h"
#if CONFIG_STEADKEY_TRANSPORT_BLE && CONFIG_STEADKEY_TRANSPORT_USB
#include "s3_radio_entropy.h"
#endif

static bool hardware_entropy(uint8_t output[32])
{
#if CONFIG_BT_ENABLED
    esp_bt_controller_status_t controller = esp_bt_controller_get_status();
    if (controller == ESP_BT_CONTROLLER_STATUS_ENABLED) {
#if CONFIG_BT_CTRL_MODEM_SLEEP
        return false;
#else
        // The running controller keeps the RF entropy source available.
        esp_fill_random(output, 32);
        return true;
#endif
    }
    // SAR ADC is safe only before RF controller initialization. Refuse the
    // intermediate state rather than using an unconfirmed entropy source.
    if (controller != ESP_BT_CONTROLLER_STATUS_IDLE) return false;
#endif
    bootloader_random_enable();
    const bool enabled = REG_GET_BIT(APB_SARADC_CTRL2_REG, APB_SARADC_TIMER_EN) != 0;
    if (enabled) esp_fill_random(output, 32);
    bootloader_random_disable();
    return enabled;
}

static bool try_entropy(uint8_t output[32])
{
#if CONFIG_STEADKEY_TRANSPORT_BLE && CONFIG_STEADKEY_TRANSPORT_USB
    if (!s3_radio_entropy_claim()) return false;
    const bool ok = hardware_entropy(output);
    s3_radio_entropy_release();
    return ok;
#else
    return hardware_entropy(output);
#endif
}

static void wait_ms(unsigned ms)
{
    vTaskDelay((ms * configTICK_RATE_HZ + 999u) / 1000u);
}

steadkey_result platform_hardware_entropy(uint8_t output[32], unsigned *retries)
{
    return s3_entropy_read(output, retries, try_entropy, wait_ms);
}
