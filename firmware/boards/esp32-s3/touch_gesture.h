#pragma once

#include "../../platform/common/button_gesture.h"
#include "touch_filter.h"

/* The ISR queues transitions in observation order. Until the filter resolves a
 * candidate, do not let a click deadline or a hold overtake its first sample.
 * Use the original timestamp for ownership checks and gesture durations. */
static inline void touch_gesture_event(board_gesture_state *pin, int64_t *pending,
                                       touch_action action, int64_t at, board_button_sink sink)
{
    if (action == TOUCH_PENDING) {
        board_gesture_tick(pin, at - 1, sink);
        *pending = at;
        return;
    }
    if (action == TOUCH_CANCEL) {
        board_gesture_resync(pin, false, at);
    } else if (action == TOUCH_PRESS || action == TOUCH_RELEASE) {
        if (*pending) board_gesture_observe(pin, action == TOUCH_PRESS, *pending, sink);
        else board_gesture_resync(pin, action == TOUCH_PRESS, at);
    }
    *pending = 0;
}
