/* Emit the unmodified GetInfo map without provisioning a vault for every build label. */
#include "protocol/ctap_wire.h"
#include <stdio.h>

int main(void)
{
    uint8_t data[CTAP_LIMIT];
    cbor_writer writer = {.data = data, .capacity = sizeof(data)};
    ctap_wire_write_info(&writer, &(ctap_wire_info){.extensions = CTAP_EXT_USB});
    if (writer.bad) return 1;
    for (size_t i = 0; i < writer.length; ++i) printf("%02x", data[i]);
    return 0;
}
