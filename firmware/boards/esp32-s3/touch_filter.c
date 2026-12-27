#include "touch_filter.h"

/* Integer math only in the measurement ISR. Single adaptive baseline with
 * noise-scaled hysteresis and no enclosure-specific band cutoffs. */
enum {
    MIN_PRESS_BPS = 200,           /* 2.00% minimum press delta */
    RELEASE_RATIO_BPS = 6500,      /* release at 65% of active press threshold */
    NOISE_MULT = 10,               /* scale threshold above high-frequency jitter */
    NOISE_CAP_BPS = 150,           /* clamp noise estimate at 1.50% of baseline */
    IDLE_BAND_BPS = 60,            /* +/-0.60% quiet band around baseline */
    NOISE_STEP_BPS = 80,           /* ignore large jumps when learning idle noise */
    SNAP_DROP_BPS = 500,           /* -5.00% sustained drop snaps baseline down */
    SETTLE_SPAN_BPS = 50,          /* +/-0.50% target quiet span during startup */
    SETTLE_MIN_US = 400000,        /* minimum startup settle duration */
    SETTLE_MAX_US = 1000000,       /* hard cap so noisy enclosures still arm */
    SNAP_DROP_US = 300000,         /* sustained drop before downward snap */
    DROP_COOLDOWN_US = 120000,
    TAU_DOWN_US = 5000000,         /* slow downward tracking resists release undershoot */
    TAU_UP_IDLE_US = 2000000,      /* continuous upward drift tracking (idle) */
    TAU_UP_HIGH_US = 5000000,      /* slower upward tracking below press threshold */
    TAU_NOISE_US = 400000,         /* high-frequency noise EMA */
    PRESS_DEBOUNCE_US = 40000,     /* press confirmation delay */
    RISING_TIMEOUT_US = 400000,    /* abort stalled rising candidate */
    RELEASE_DEBOUNCE_US = 60000,   /* release confirmation delay */
    MAX_HOLD_REBASE_US = 10000000, /* safety rebase for stuck elevation / new grip */
    REBASE_COOLDOWN_US = 200000,
};

static int32_t fraction(int32_t value, int32_t units)
{
    return (int32_t)(((int64_t)value * units + 5000) / 10000);
}

static int32_t abs32(int32_t value)
{
    return value < 0 ? -value : value;
}

static int32_t ema_step(int32_t current_q8, int32_t target_q8, int64_t elapsed, int64_t tau)
{
    const int32_t diff = target_q8 - current_q8;
    if (!diff || elapsed <= 0) return current_q8;
    if (elapsed >= tau) return target_q8;
    int32_t step = (int32_t)(((int64_t)diff * elapsed) / tau);
    if (!step) step = diff > 0 ? 1 : -1;
    return current_q8 + step;
}

static touch_action settle(touch_filter *s, int64_t now, int64_t elapsed, int32_t value)
{
    const int32_t span = fraction(value, SETTLE_SPAN_BPS);
    if (!s->settle_start) {
        s->settle_start = s->since = now;
        s->low = s->high = s->previous = value;
        s->base = value * 256;
        s->noise = 0;
        return TOUCH_NONE;
    }
    if ((value > s->low + span || value < s->high - span) &&
        now - s->settle_start < SETTLE_MAX_US) {
        s->since = now;
        s->low = s->high = value;
        s->base = value * 256;
    }
    if (value < s->low) s->low = value;
    if (value > s->high) s->high = value;
    const int32_t step = abs32(value - s->previous);
    s->previous = value;
    s->base = ema_step(s->base, value * 256, elapsed, 100000);
    s->noise = ema_step(s->noise, step * 256, elapsed, TAU_NOISE_US);
    if (now - s->since >= SETTLE_MIN_US || now - s->settle_start >= SETTLE_MAX_US) {
        const int32_t base = (s->base + 128) / 256;
        const int32_t cap = fraction(base, NOISE_CAP_BPS) * 256;
        if (s->noise > cap) s->noise = cap;
        s->phase = TOUCH_IDLE;
        s->since = 0;
    }
    return TOUCH_NONE;
}

touch_action touch_filter_sample(touch_filter *s, int64_t now, uint32_t smooth)
{
    if (smooth < 100 || smooth > 0x3fffff) return TOUCH_NONE;
    if (s->last && (now <= s->last || now - s->last > TOUCH_MAX_GAP_US)) {
        const bool armed = s->phase != TOUCH_SETTLE;
        *s = (touch_filter){0};
        return armed ? TOUCH_CANCEL : TOUCH_NONE;
    }
    const int64_t elapsed = s->last ? now - s->last : 0;
    s->last = now;
    const int32_t value = (int32_t)smooth;
    if (s->phase == TOUCH_SETTLE) return settle(s, now, elapsed, value);

    const int32_t step = abs32(value - s->previous);
    s->previous = value;
    const int32_t base = (s->base + 128) / 256;

    /* A held start or releasing a grip can leave the baseline too high.
     * Require a sustained drop before snapping downward. */
    if (s->phase == TOUCH_IDLE && value < base - fraction(base, SNAP_DROP_BPS)) {
        if (!s->quiet) s->quiet = now;
        if (now - s->quiet >= SNAP_DROP_US) {
            s->base = value * 256;
            s->noise = 0;
            s->quiet = 0;
            s->cooldown = now + DROP_COOLDOWN_US;
        }
        return TOUCH_NONE;
    }
    s->quiet = 0;

    const int32_t delta = value - base;
    const int32_t min_press = fraction(base, MIN_PRESS_BPS);
    const int32_t noise_press = ((s->noise + 128) / 256) * NOISE_MULT;
    const int32_t press_thresh = noise_press > min_press ? noise_press : min_press;
    const int32_t release_thresh = fraction(press_thresh, RELEASE_RATIO_BPS);
    const bool active = delta >= press_thresh;
    const bool keep = delta >= release_thresh;

    switch (s->phase) {
    case TOUCH_IDLE:
        if (!active) {
            const int32_t idle_band = fraction(base, IDLE_BAND_BPS);
            /* Estimate high-frequency jitter from sample-to-sample steps only,
             * so slow drift or lingering offset cannot blind the detector. */
            if (abs32(delta) <= fraction(base, NOISE_STEP_BPS) &&
                step < fraction(base, NOISE_STEP_BPS)) {
                const int32_t cap = fraction(base, NOISE_CAP_BPS) * 256;
                s->noise = ema_step(s->noise, step * 256, elapsed, TAU_NOISE_US);
                if (s->noise > cap) s->noise = cap;
            }
            const int64_t tau = delta < 0 ? TAU_DOWN_US
                : (delta < idle_band ? TAU_UP_IDLE_US : TAU_UP_HIGH_US);
            s->base = ema_step(s->base, value * 256, elapsed, tau);
        }
        if (active && now >= s->cooldown) {
            s->since = now;
            s->phase = TOUCH_RISING;
            return TOUCH_PENDING;
        }
        break;
    case TOUCH_RISING:
        if (!keep || now - s->since > RISING_TIMEOUT_US) {
            s->phase = TOUCH_IDLE;
            return TOUCH_RESUME;
        }
        if (active && now - s->since >= PRESS_DEBOUNCE_US) {
            s->down_since = s->since;
            s->phase = TOUCH_DOWN;
            return TOUCH_PRESS;
        }
        break;
    case TOUCH_DOWN:
        if (now - s->down_since >= MAX_HOLD_REBASE_US) {
            s->base = value * 256;
            s->noise = 0;
            s->cooldown = now + REBASE_COOLDOWN_US;
            s->phase = TOUCH_IDLE;
            return TOUCH_CANCEL;
        }
        if (!keep) {
            s->since = now;
            s->phase = TOUCH_FALLING;
            return TOUCH_PENDING;
        }
        break;
    case TOUCH_FALLING:
        if (keep) {
            s->phase = TOUCH_DOWN;
            return TOUCH_RESUME;
        }
        if (now - s->since >= RELEASE_DEBOUNCE_US) {
            s->phase = TOUCH_IDLE;
            return TOUCH_RELEASE;
        }
        break;
    case TOUCH_SETTLE:
        break;
    }
    return TOUCH_NONE;
}
