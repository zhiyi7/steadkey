#pragma once

#include "hal/crypto_platform.h"
#include <string.h>

/* Never hold the radio gate during a delay. Seed + nonce share 300 ms of waits. */
static inline steadkey_result s3_entropy_read(uint8_t output[32], unsigned *retries,
    bool (*sample)(uint8_t[32]), void (*wait_ms)(unsigned))
{
    static const unsigned delays[] = {10, 20, 40, 80, 150};
    while (!sample(output)) {
        if (*retries >= sizeof(delays) / sizeof(delays[0])) {
            memset(output, 0, 32);
            return STEADKEY_ERR_RANDOM_GENERATION_FAILED;
        }
        wait_ms(delays[(*retries)++]);
    }
    return STEADKEY_OK;
}
