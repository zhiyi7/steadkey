#pragma once

#include <stdbool.h>
#include <stdint.h>

enum { TOUCH_MAX_GAP_US = 120000 };

typedef enum {
    TOUCH_SETTLE, TOUCH_IDLE, TOUCH_RISING, TOUCH_DOWN, TOUCH_FALLING
} touch_phase;

typedef struct {
    touch_phase phase;
    int64_t last, settle_start, since, down_since, quiet, cooldown;
    int32_t low, high, previous;
    int32_t base, noise; /* Q8 */
} touch_filter;

typedef enum {
    TOUCH_NONE, TOUCH_PENDING, TOUCH_RESUME, TOUCH_PRESS, TOUCH_RELEASE, TOUCH_CANCEL
} touch_action;

touch_action touch_filter_sample(touch_filter *s, int64_t now, uint32_t smooth);
