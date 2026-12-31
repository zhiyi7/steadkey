#pragma once

#include "esp_flash_encrypt.h"
#include "esp_partition.h"
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

/* The application gate owns this state. The mapped bytes are the sealed
 * filesystem image, not decoded records or authorization state. */
typedef struct {
    const uint8_t *data;
    esp_partition_mmap_handle_t handle;
    bool scoped;
    bool unavailable;
} vault_flash_map;

static inline void vault_flash_map_release(vault_flash_map *map)
{
    if (map->data) {
        esp_partition_munmap(map->handle);
        map->data = NULL;
    }
}

static inline void vault_flash_map_begin(vault_flash_map *map)
{
    map->scoped = true;
    map->unavailable = false;
}

static inline void vault_flash_map_end(vault_flash_map *map)
{
    vault_flash_map_release(map);
    map->scoped = false;
}

static inline esp_err_t vault_flash_map_read(vault_flash_map *map,
    const esp_partition_t *partition, size_t offset, void *data, size_t size)
{
    if (offset > partition->size || size > partition->size - offset) return ESP_ERR_INVALID_SIZE;
    if (!size) return ESP_OK;
    if (map->scoped && !map->data && !map->unavailable) {
        const void *mapped = NULL;
        /* Preserve esp_partition_read semantics on any encrypted Flash configuration.
         * Do not use BLOCKS_WRITE: unrelated system/NVS writes must not wait on the gate. */
        if (partition->encrypted || esp_flash_encryption_enabled() ||
            esp_partition_mmap(partition, 0, partition->size, ESP_PARTITION_MMAP_DATA,
                &mapped, &map->handle) != ESP_OK) {
            map->unavailable = true;
        } else {
            map->data = mapped;
        }
    }
    if (map->data) {
        memcpy(data, map->data + offset, size);
        return ESP_OK;
    }
    return esp_partition_read(partition, offset, data, size);
}

static inline esp_err_t vault_flash_map_write(vault_flash_map *map,
    const esp_partition_t *partition, size_t offset, const void *data, size_t size)
{
    vault_flash_map_release(map);
    return esp_partition_write(partition, offset, data, size);
}

static inline esp_err_t vault_flash_map_erase(vault_flash_map *map,
    const esp_partition_t *partition, size_t offset, size_t size)
{
    vault_flash_map_release(map);
    return esp_partition_erase_range(partition, offset, size);
}

/* Only the S3 application gate may bracket mapped reads. */
void steadkey_s3_vault_read_scope_begin(void);
void steadkey_s3_vault_read_scope_end(void);
