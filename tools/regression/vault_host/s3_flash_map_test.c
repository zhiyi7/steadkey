#include <assert.h>
#include <stdio.h>
#include "vault_flash_map.h"

static uint8_t flash[4096], snapshot[4096];
static bool live, mapping_fails, encrypted, write_fails;
static unsigned maps, unmaps, direct_reads;

bool esp_flash_encryption_enabled(void) { return encrypted; }

esp_err_t esp_partition_mmap(const esp_partition_t *p, size_t offset, size_t size,
    esp_partition_mmap_flag_t flags, const void **out, esp_partition_mmap_handle_t *handle)
{
    assert(!live && offset == 0 && size == p->size && flags == ESP_PARTITION_MMAP_DATA);
    ++maps;
    if (mapping_fails) return ESP_ERR_NO_MEM;
    // A snapshot deliberately returns stale bytes unless the mapping is replaced.
    memcpy(snapshot, flash, size);
    *out = snapshot;
    *handle = 1;
    live = true;
    return ESP_OK;
}

void esp_partition_munmap(esp_partition_mmap_handle_t handle)
{
    assert(live && handle == 1);
    live = false;
    ++unmaps;
}

esp_err_t esp_partition_read(const esp_partition_t *p, size_t offset, void *out, size_t size)
{
    assert(offset + size <= p->size);
    ++direct_reads;
    memcpy(out, flash + offset, size);
    return ESP_OK;
}

esp_err_t esp_partition_write(const esp_partition_t *p, size_t offset, const void *data, size_t size)
{
    assert(!live && offset + size <= p->size);
    if (write_fails) return ESP_FAIL;
    memcpy(flash + offset, data, size);
    return ESP_OK;
}

esp_err_t esp_partition_erase_range(const esp_partition_t *p, size_t offset, size_t size)
{
    assert(!live && offset + size <= p->size);
    memset(flash + offset, 0xff, size);
    return ESP_OK;
}

int main(void)
{
    esp_partition_t p = {.size = sizeof(flash)};
    vault_flash_map map = {0};
    uint8_t value;
    flash[3] = 0x41;
    assert(vault_flash_map_read(&map, &p, 3, &value, 1) == ESP_OK && value == 0x41);
    assert(!maps && direct_reads == 1);
    vault_flash_map_begin(&map);
    assert(!vault_flash_map_read(&map, &p, 3, &value, 1) && value == 0x41);
    assert(!vault_flash_map_read(&map, &p, 3, &value, 1) && value == 0x41);
    assert(live && maps == 1 && direct_reads == 1);
    value = 0x42;
    assert(!vault_flash_map_write(&map, &p, 3, &value, 1));
    assert(!live && unmaps == 1);
    assert(!vault_flash_map_read(&map, &p, 3, &value, 1) && value == 0x42 && maps == 2);
    write_fails = true;
    assert(vault_flash_map_write(&map, &p, 3, &value, 1) == ESP_FAIL && !live);
    write_fails = false;
    assert(!vault_flash_map_read(&map, &p, 3, &value, 1) && value == 0x42);
    assert(!vault_flash_map_erase(&map, &p, 0, p.size));
    assert(!live && !vault_flash_map_read(&map, &p, 3, &value, 1) && value == 0xff);
    vault_flash_map_end(&map);
    assert(!live && unmaps == maps);

    mapping_fails = true;
    vault_flash_map_begin(&map);
    const unsigned attempts = maps;
    assert(!vault_flash_map_read(&map, &p, 3, &value, 1) && value == 0xff);
    assert(!vault_flash_map_read(&map, &p, 3, &value, 1) && maps == attempts + 1);
    vault_flash_map_end(&map);
    mapping_fails = false;

    vault_flash_map_begin(&map);
    assert(!vault_flash_map_read(&map, &p, 3, &value, 1) && live);
    vault_flash_map_end(&map);
    assert(!live);
    encrypted = true;
    vault_flash_map_begin(&map);
    const unsigned prior = maps;
    assert(!vault_flash_map_read(&map, &p, 3, &value, 1) && maps == prior);
    assert(vault_flash_map_read(&map, &p, p.size, &value, 1) == ESP_ERR_INVALID_SIZE);
    vault_flash_map_end(&map);
    encrypted = false;
    p.encrypted = true;
    vault_flash_map_begin(&map);
    assert(!vault_flash_map_read(&map, &p, 3, &value, 1) && maps == prior);
    vault_flash_map_end(&map);
    puts("S3 mapped read lifecycle: OK");
}
