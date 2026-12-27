#pragma once

#include <stdbool.h>
#include <stdint.h>

enum { TOUCH_MAX_GAP_US = 32000 };

typedef enum {
    TOUCH_SETTLE, TOUCH_IDLE, TOUCH_RISING, TOUCH_DOWN, TOUCH_FALLING
} touch_phase;

typedef struct {
    touch_phase phase;
    int64_t last, since, quiet, tracking, changed, stable, weak, cooldown;
    int64_t idle_since, idle_last;
    int32_t low, high, previous, anchor, weak_anchor;
    int32_t base, upper; /* Q8 */
    bool band;        /* Current sample uses the upper reference. */
    bool wide;        /* This contact has visited the upper band. */
    bool upper_press, weak_press;
} touch_filter;

typedef enum {
    TOUCH_NONE, TOUCH_PENDING, TOUCH_RESUME, TOUCH_PRESS, TOUCH_RELEASE, TOUCH_CANCEL
} touch_action;

touch_action touch_filter_sample(touch_filter *s, int64_t now, uint32_t smooth);
