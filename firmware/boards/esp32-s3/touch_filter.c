#include "touch_filter.h"

/* Integer math only in the measurement ISR. Thresholds in basis points
 * relative to the active idle level, never absolute electrode counts. */
enum {
    LOW_PRESS = 215, LOW_RELEASE = 145, WEAK_PRESS = 172, WEAK_RELEASE = 160,
    UPPER_PRESS = 440, UPPER_RELEASE = 300,
    BAND_BOUNDARY = 780, UPPER_OFFSET = 1130,
    IDLE_TOLERANCE = 60, WEAK_TOLERANCE = 12,
};

static int32_t fraction(int32_t value, int32_t units)
{
    return (int32_t)(((int64_t)value * units + 5000) / 10000);
}

static bool outside(int32_t value, int32_t center, int32_t width)
{
    return value < center - width || value > center + width;
}

static touch_action settle(touch_filter *s, int64_t now, int32_t value)
{
    const int32_t span = fraction(value, 50);
    if (!s->since || value > s->low + span || value < s->high - span) {
        s->since = now;
        s->low = s->high = value;
        s->base = value * 256;
    }
    if (value < s->low) s->low = value;
    if (value > s->high) s->high = value;
    s->base += (value * 256 - s->base) / 12;
    if (now - s->since >= 480000) s->phase = TOUCH_IDLE;
    return TOUCH_NONE;
}

touch_action touch_filter_sample(touch_filter *s, int64_t now, uint32_t smooth)
{
    if (smooth < 100 || smooth > 0x3fffff ||
        (s->last && (now <= s->last || now - s->last > TOUCH_MAX_GAP_US))) {
        const bool armed = s->phase != TOUCH_SETTLE;
        *s = (touch_filter){0};
        return armed ? TOUCH_CANCEL : TOUCH_NONE;
    }
    const int64_t elapsed = s->last ? now - s->last : 0;
    s->last = now;
    const int32_t value = (int32_t)smooth;
    if (s->phase == TOUCH_SETTLE) return settle(s, now, value);

    const int32_t base = (s->base + 128) / 256;
    /* A held start can hide the lower idle level. Require a sustained drop. */
    if (s->phase == TOUCH_IDLE && value < base - fraction(base, 350)) {
        if (!s->quiet) s->quiet = now;
        if (now - s->quiet >= 80000) {
            s->base = value * 256;
            s->upper = 0;
            s->tracking = s->quiet = 0;
            s->cooldown = now + 160000;
        }
        return TOUCH_NONE;
    }
    s->quiet = 0;

    /* A change of grip can move the idle level to a second plateau.
     * Seed it relative to the lower baseline and track only near-idle samples. */
    const bool band = value >= base + fraction(base, BAND_BOUNDARY);
    const int32_t upper = s->upper ? (s->upper + 128) / 256 : base + fraction(base, UPPER_OFFSET);
    const int32_t ref = band ? upper : base;
    const int32_t delta = value - ref;
    const bool active = delta >= fraction(ref, band ? UPPER_PRESS : LOW_PRESS);
    const bool keep = delta >= fraction(ref, band ? UPPER_RELEASE : LOW_RELEASE);
    if (outside(value, s->anchor, fraction(base, 50))) {
        s->stable = now;
        s->anchor = value;
    }
    if (s->previous && (outside(value, s->previous, fraction(base, 450)) || band != s->band))
        s->changed = now;
    s->previous = value;
    s->band = band;
    const bool calm = now - s->changed > 650000;
    /* Weak touches require a quiet approach, a narrow plateau lasting 280 ms
     * and a return to idle. A slow grip change alone must not relax the gate. */
    const bool weak = !band && calm && delta >= fraction(base, WEAK_PRESS) &&
        s->idle_last - s->idle_since >= 360000;
    switch (s->phase) {
    case TOUCH_IDLE:
        if (!outside(value, base, fraction(base, IDLE_TOLERANCE))) {
            if (now - s->idle_last > 36000) s->idle_since = now;
            s->idle_last = now;
        }
        if (!band && delta < fraction(base, IDLE_TOLERANCE)) {
            const int32_t change = value * 256 - s->base;
            s->base += (int32_t)((int64_t)change * elapsed / (change < 0 ? 80000 : 1000000));
        }
        if (band && delta < fraction(ref, 120) && delta > -fraction(ref, 250)) {
            if (!s->tracking) s->tracking = now;
            if (now - s->tracking > 300000) {
                if (!s->upper) s->upper = upper * 256;
                s->upper += (int32_t)((int64_t)(value * 256 - s->upper) * elapsed / 1000000);
            }
        } else s->tracking = 0;
        if ((active || (weak && now - s->idle_last < 240000)) && now >= s->cooldown &&
            (band || (delta < fraction(base, 600) && (calm || now - s->stable >= 80000)))) {
            s->since = s->weak = now;
            s->weak_anchor = value;
            s->phase = TOUCH_RISING;
            s->wide = band;
            return TOUCH_PENDING;
        }
        break;
    case TOUCH_RISING: {
        if (!keep || now - s->since > 600000) {
            s->phase = TOUCH_IDLE;
            return TOUCH_RESUME;
        }
        s->wide |= band;
        if (!weak || outside(value, s->weak_anchor, fraction(base, WEAK_TOLERANCE))) {
            s->weak = now;
            s->weak_anchor = value;
        }
        const bool normal_press = active && now - s->since >= (s->wide ? 104000 : 40000) &&
            (band || (delta < fraction(base, 600) && now - s->stable >= 20000));
        const bool steady_press = weak && !s->wide && now - s->weak >= 280000;
        if (normal_press || steady_press) {
            s->upper_press = band;
            s->weak_press = !normal_press;
            s->phase = TOUCH_DOWN;
            return TOUCH_PRESS;
        }
        break;
    }
    case TOUCH_DOWN:
        if (active) s->weak_press = false;
        s->wide |= band;
        if (band && active) s->upper_press = true;
        if (!keep || (s->weak_press && delta < fraction(base, WEAK_RELEASE))) {
            s->phase = TOUCH_FALLING;
            s->since = now;
            return TOUCH_PENDING;
        }
        break;
    case TOUCH_FALLING:
        if (keep && (!s->weak_press || delta >= fraction(base, WEAK_RELEASE))) {
            s->phase = TOUCH_DOWN;
            return TOUCH_RESUME;
        }
        if (now - s->since >= (s->wide ? 100000 : 60000) && (!s->wide || now - s->stable >= 96000)) {
            s->phase = TOUCH_IDLE;
            s->tracking = 0;
            if ((band && !s->upper_press) || (s->weak_press && delta > fraction(base, 70)))
                return TOUCH_CANCEL;
            return TOUCH_RELEASE;
        }
        if (now - s->since > 500000) {
            *s = (touch_filter){0};
            return TOUCH_CANCEL;
        }
        break;
    case TOUCH_SETTLE:
        break;
    }
    return TOUCH_NONE;
}
