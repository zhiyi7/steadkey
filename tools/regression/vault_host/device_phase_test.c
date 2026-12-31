#include "usecase/device.h"
#include "bootstrap.h"
#include "hal/platform_runtime.h"
#include "hal/protection_bonds.h"
#include "hal/vault_storage.h"
#include "root_key/root_service.h"
#include "usecase/fido.h"
#include "usecase/oath.h"
#include "usecase/pin_vault.h"
#include "usecase/settings.h"
#include "usecase/shortcut.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

steadkey_settings steadkey_config = {.name = "SteadKey"};

static bool runtime_available = true;
static steadkey_result pin_status_result = STEADKEY_OK;
static bool pin_change_pending;
static unsigned pin_status_calls;

bool steadkey_runtime_available(void) { return runtime_available; }
bool steadkey_runtime_read_only(void) { return !runtime_available; }

steadkey_result pin_vault_get_status(pin_vault_status *out)
{
    ++pin_status_calls;
    if (pin_status_result != STEADKEY_OK) return pin_status_result;
    *out = (pin_vault_status){.configured = true, .change_pending = pin_change_pending};
    return STEADKEY_OK;
}

void platform_read_device_info(platform_device_info *info)
{
    memset(info, 0, sizeof(*info));
    info->version = "test";
    info->date = "";
    info->time = "";
    info->sdk = "";
    info->model = "host";
    info->reset_reason = "";
    info->storage_backend = "host";
}

int64_t platform_time_us(void) { return 0; }
unsigned platform_credential_capacity(void) { return 512; }
unsigned platform_totp_capacity(void) { return 256; }
bool root_service_is_software(void) { return true; }
steadkey_result steadkey_shortcut_count(uint32_t *count) { *count = 0; return STEADKEY_OK; }
steadkey_result fido_inventory(uint32_t *resident, uint32_t *estimated_remaining)
{
    *resident = 0;
    *estimated_remaining = 0;
    return STEADKEY_OK;
}
steadkey_result oath_count(uint32_t *out) { *out = 0; return STEADKEY_OK; }
steadkey_result vault_read_capacity(vault_storage_info *out)
{
    memset(out, 0, sizeof(*out));
    return STEADKEY_OK;
}
int protection_bonds_count(void) { return 0; }
int protection_bonds_capacity(void) { return 0; }
int protection_bonds_list(uint8_t *out, int max) { (void)out; (void)max; return 0; }
bool protection_bonds_delete(const uint8_t *id) { (void)id; return false; }

static void assert_phase(uint8_t expected)
{
    assert(steadkey_device_read_hello().phase == expected);
    assert(steadkey_device_read_info().phase == expected);
}

int main(void)
{
    /* Runtime unavailable (e.g. legacy BlueKey root binding or storage init failure). */
    runtime_available = false;
    pin_status_calls = 0;
    pin_status_result = STEADKEY_OK;
    pin_change_pending = false;
    assert_phase(4);
    assert(pin_status_calls == 0);

    /* Runtime available, but PIN vault status cannot be read. */
    runtime_available = true;
    pin_status_calls = 0;
    pin_status_result = STEADKEY_ERR_RECORD_FORMAT_INVALID;
    assert_phase(4);
    assert(pin_status_calls == 2);

    /* Healthy vault with normal state and pending PIN change. */
    pin_status_result = STEADKEY_OK;
    pin_change_pending = false;
    assert_phase(0);
    pin_change_pending = true;
    assert_phase(1);

    puts("PASS device hello/info vault phase reporting");
    return 0;
}
