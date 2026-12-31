#include "entropy_retry.h"
#include <assert.h>
#include <stdio.h>

static unsigned attempts, failures, waits, elapsed;

static bool sample(uint8_t out[32])
{
    memset(out, 0xab, 32);
    return ++attempts > failures;
}

static void wait_ms(unsigned ms)
{
    static const unsigned expected[] = {10, 20, 40, 80, 150};
    assert(waits < 5 && expected[waits] == ms);
    ++waits;
    elapsed += ms;
}

int main(void)
{
    uint8_t out[32];
    for (failures = 0; failures <= 6; ++failures) {
        attempts = waits = elapsed = 0;
        unsigned retries = 0;
        steadkey_result rc = s3_entropy_read(out, &retries, sample, wait_ms);
        assert(attempts == waits + 1 && retries == waits);
        if (failures < 6) {
            assert(!rc && waits == failures && out[0] == 0xab);
        } else {
            assert(rc == STEADKEY_ERR_RANDOM_GENERATION_FAILED && elapsed == 300);
            assert(!memcmp(out, (uint8_t[32]){0}, 32));
        }
    }

    // Startup asks for both seed and nonce. No second backoff budget.
    unsigned retries = 0;
    attempts = waits = elapsed = 0;
    failures = 3;
    assert(!s3_entropy_read(out, &retries, sample, wait_ms) && elapsed == 70);
    failures = 7;
    assert(s3_entropy_read(out, &retries, sample, wait_ms) == STEADKEY_ERR_RANDOM_GENERATION_FAILED);
    assert(attempts == 7 && waits == 5 && elapsed == 300);
    assert(!memcmp(out, (uint8_t[32]){0}, 32));
    puts("PASS S3 immediate entropy, bounded retries, shared seed budget and failure zeroization");
    return 0;
}
