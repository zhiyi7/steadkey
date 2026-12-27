#include "../../firmware/boards/esp32-s3/touch_gesture.h"
#include <assert.h>

static touch_filter filter;
static board_gesture_state pin;
static int64_t now, pending;
static unsigned count;
static button_event event;

static void capture_touch(const button_event *e)
{
    ++count;
    event = *e;
}

static void sample(unsigned value, int ms)
{
    assert(ms % 8 == 0);
    while (ms > 0) {
        now += 8000;
        touch_action action = touch_filter_sample(&filter, now, value);
        if (action != TOUCH_NONE)
            touch_gesture_event(&pin, &pending, action, now, capture_touch);
        if (!pending) board_gesture_tick(&pin, now, capture_touch);
        ms -= 8;
    }
}

static void start(unsigned value)
{
    now = pending = count = 0;
    filter = (touch_filter){0};
    board_gesture_reset(&pin, 7, false, 0);
    board_gesture_set_single_only(&pin, true);
    pin.next_hold_ms = 3000;
    sample(value, 1040);
    assert(!count && filter.phase == TOUCH_IDLE);
}

void test_s3_touch_filter(void)
{
    /* Held through power-up, then released to the actual idle level. */
    start(16000);
    sample(14000, 1200);
    sample(14250, 96);
    sample(14000, 480);
    assert(!count);
    sample(14250, 480);
    sample(14000, 160);
    assert(count == 1 && event.key.gesture == BUTTON_CLICK_1);
    sample(14000, 600);
    sample(14290, 3200);
    sample(14000, 160);
    assert(count == 2 && event.key.gesture == BUTTON_HOLD_REACHED && event.held_us >= 3000000);

    /* A weak contact must settle and return to idle, not to another grip. */
    start(14000);
    for (int i = 0; i < 16; ++i) sample(i % 2 ? 14250 : 14290, 40);
    sample(14000, 640);
    sample(14260, 440);
    sample(14180, 160);
    sample(14000, 160);
    assert(!count);

    /* Moving between two idle plateaus must not cause a click. */
    start(14000);
    sample(15600, 1600);
    sample(14000, 800);
    assert(!count);
    sample(16800, 3600);
    sample(15600, 200);
    assert(count == 1 && event.key.gesture == BUTTON_HOLD_REACHED && !pin.down);

    /* Releasing just before a deadline wins even during release validation. */
    start(14000);
    sample(14400, 2992);
    sample(14000, 160);
    assert(!count);

    /* Incomplete IRQ history and candidates spanning a route change are lost. */
    start(14000);
    sample(14400, 320);
    now += 50000;
    sample(14000, 1040);
    sample(14400, 16);
    assert(pending);
    pending = 0;
    board_gesture_set_single_only(&pin, true);
    sample(14400, 320);
    sample(14000, 240);
    assert(!count);

    for (unsigned n = 2; n <= 5; ++n) {
        start(14000);
        board_gesture_set_single_only(&pin, false);
        for (unsigned i = 0; i < n; ++i) {
            sample(14400, 96);
            sample(14000, 120);
        }
        sample(14000, 400);
        assert(count == 1 && event.key.gesture == BUTTON_CLICK_1 + n - 1);
    }
}
