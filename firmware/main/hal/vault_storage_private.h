#pragma once

#include "hal/vault_storage.h"

/* Internal HAL access for the board backend and named record/boot owners.
 * The optional authenticated segment is bound to the sealed body and path.
 * Reading this segment never unseals the body or interprets its bytes. */
steadkey_result vault_write_item_with_proof(const char *path, const vault_item_key *key,
    const uint8_t *body, size_t body_length, const vault_item_key *proof_key,
    const uint8_t *proof, size_t proof_length);
typedef steadkey_result (*vault_proof_check)(const uint8_t *proof, void *context);
steadkey_result vault_read_checked_item(const char *path, const vault_item_key *key,
    uint8_t *body, size_t capacity, size_t *length, const vault_item_key *proof_key,
    uint8_t *proof, size_t proof_length, vault_proof_check check, void *context);
steadkey_result vault_read_item_with_proof(const char *path, const vault_item_key *key,
    uint8_t *body, size_t capacity, size_t *length, const vault_item_key *proof_key,
    uint8_t *proof, size_t proof_length);
steadkey_result vault_read_item_proof(const char *path, const vault_item_key *proof_key,
    uint8_t *proof, size_t proof_length, size_t body_limit);

/* Only the root binding bypasses normal sealing. Bootstrap validates its format. */
enum { VAULT_BOOT_ROOT_FRAME_SIZE = 237 };
steadkey_result vault_read_boot_frame(uint8_t *frame, size_t length);
steadkey_result vault_write_boot_frame(const uint8_t *frame, size_t length);
