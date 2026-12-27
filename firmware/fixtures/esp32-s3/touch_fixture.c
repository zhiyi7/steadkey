/* Isolated physical regression. Repeat for each pair of startup and test grips:
 * normal insertion, light insertion, hands-off RESET x held, resting on desk.
 * The fixture never drives the electrode or starts the credential application. */
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "hal/board_buttons.h"
#include "hal/board_capabilities.h"
#include "hal/board_hardware.h"
#include "hal/platform_runtime.h"
#include <stdio.h>

static uint8_t electrode;
static unsigned clicks, holds;
static bool failed;

static void observe(const button_event *event)
{
    if (event->key.gpio != electrode) return;
    if (event->key.gesture == BUTTON_CLICK_1) ++clicks;
    else if (event->key.gesture == BUTTON_HOLD_REACHED && event->held_us >= 3000000) ++holds;
    else failed = true;
}

static void check_window(const char *prompt, int seconds, unsigned want_clicks, unsigned want_holds)
{
    clicks = holds = 0;
    printf("TOUCH_FIXTURE %s (%d s)\n", prompt, seconds);
    const int64_t until = platform_time_us() + seconds * INT64_C(1000000);
    do {
        int64_t gap;
        board_buttons_service(observe, &gap);
        if (gap >= 0) failed = true;
        board_buttons_wait_until(until);
    } while (platform_time_us() < until);
    if (clicks != want_clicks || holds != want_holds) failed = true;
    printf("TOUCH_FIXTURE clicks=%u holds=%u failures=%u\n", clicks, holds, (unsigned)failed);
}

void __wrap_app_main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    board_hardware_init();
    electrode = board_hardware_default_confirm_pin();
    if (board_buttons_start() != STEADKEY_OK) {
        puts("TOUCH_FIXTURE FAIL startup");
        return;
    }
    board_buttons_set_main_key(electrode);
    board_buttons_set_single_only(true);
    board_buttons_set_hold_ms(electrode, 3000);
    check_window("Settle, then handle the cable and edges only", 8, 0, 0);
    check_window("Tap the covered electrode three times, two seconds apart", 10, 3, 0);
    check_window("Hold the electrode for four seconds, then release", 8, 0, 1);
    check_window("Change grip without touching the electrode", 5, 0, 0);
    printf("TOUCH_FIXTURE RESULT %s\n", failed ? "FAIL" : "PASS");
    board_hardware_lights(1u << (failed ? LIGHT_RED : LIGHT_GREEN));
    for (;;) vTaskDelay(pdMS_TO_TICKS(1000));
}
