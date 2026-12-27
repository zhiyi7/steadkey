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
    sample(14320, 80);
    sample(14000, 160);
    assert(count == 1 && event.key.gesture == BUTTON_CLICK_1);

    /* Quick and strong contacts across the old 6%-16% dead zone work directly. */
    for (unsigned peak = 14350; peak <= 16500; peak += 450) {
        start(14000);
        sample(peak, 64);
        sample(14000, 120);
        assert(count == 1 && event.key.gesture == BUTTON_CLICK_1);
    }

    /* Two consecutive long presses stay reliable even with strong contacts. */
    start(14000);
    sample(15200, 3200);
    sample(14000, 240);
    assert(count == 1 && event.key.gesture == BUTTON_HOLD_REACHED && event.held_us >= 3000000);
    sample(15200, 3200);
    sample(14000, 240);
    assert(count == 2 && event.key.gesture == BUTTON_HOLD_REACHED && event.held_us >= 3000000);

    /* Slow upward drift (e.g. thermal/enclosure settling) never triggers a phantom hold. */
    start(14000);
    for (int i = 1; i <= 120; ++i) sample(14000 + i * 8, 200); /* +960 (+6.9%) over 24 s */
    assert(!count && !pin.down && filter.phase == TOUCH_IDLE);

    /* Post-release negative undershoot followed by recovery must not latch a phantom hold. */
    start(15080);
    for (int i = 0; i < 3; ++i) {
        sample(16000, 160);
        sample(14760, 1000);
    }
    sample(14560, 800);
    sample(15080, 4000);
    assert(count == 3 && event.key.gesture == BUTTON_CLICK_1 && !pin.down && filter.phase == TOUCH_IDLE);

    /* A noisy startup still finishes settling within the hard cap. */
    now = pending = count = 0;
    filter = (touch_filter){0};
    board_gesture_reset(&pin, 7, false, 0);
    board_gesture_set_single_only(&pin, true);
    pin.next_hold_ms = 3000;
    for (int i = 0; i < 140; ++i) sample(i % 2 ? 14000 : 14200, 8);
    assert(!count && filter.phase == TOUCH_IDLE);

    /* Brief spikes and corrupted readings do not trigger or wipe the baseline. */
    start(14000);
    sample(14600, 24);
    sample(14000, 240);
    assert(touch_filter_sample(&filter, now + 8000, 0) == TOUCH_NONE);
    assert(filter.phase == TOUCH_IDLE && !count);

    /* Stuck elevation longer than any hold rebases cleanly without locking up. */
    start(14000);
    sample(15600, 10200);
    assert(count == 1 && event.key.gesture == BUTTON_HOLD_REACHED && !pin.down);
    sample(16800, 80);
    sample(15600, 160);
    assert(count == 2 && event.key.gesture == BUTTON_CLICK_1);

    /* Brief scheduling gaps (< TOUCH_MAX_GAP_US) keep the active filter intact. */
    start(14000);
    now += 64000;
    sample(14400, 80);
    sample(14000, 160);
    assert(count == 1 && event.key.gesture == BUTTON_CLICK_1);

    /* Releasing just before a deadline wins even during release validation. */
    start(14000);
    sample(14400, 2992);
    sample(14000, 160);
    assert(!count);

    /* Incomplete IRQ history and candidates spanning a route change are lost. */
    start(14000);
    sample(14400, 320);
    now += 200000;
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
            sample(14400, 80);
            sample(14000, 120);
        }
        sample(14000, 400);
        assert(count == 1 && event.key.gesture == BUTTON_CLICK_1 + n - 1);
    }
}
