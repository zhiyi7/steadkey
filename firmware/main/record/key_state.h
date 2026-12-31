#pragma once
#include "hal/vault_storage.h"
#include <stdbool.h>

typedef enum { KEY_PIN = 1, KEY_OATH = 2 } key_domain;
typedef enum { KEY_INITIAL = 1, KEY_UPGRADE, KEY_CHANGE, KEY_RESTORE } key_operation;
typedef steadkey_result (*key_finish)(void);
/* For legacy credentials only. NULL means the caller supplied the legacy key in dek. */
typedef steadkey_result (*legacy_key_fn)(const uint8_t *credential, vault_item_key *dek);

/* Credential bytes use the canonical legacy wire encoding, including area.
 * Serialized by the business worker. A published intent blocks normal reads. */
void key_state_init_reserve(void);
steadkey_result key_state_read(key_domain domain, uint8_t *credential, bool *legacy);
steadkey_result key_state_pending(key_domain domain, bool *pending);
steadkey_result key_state_resume(key_domain domain, key_finish finish);
steadkey_result key_state_open(key_domain domain, const uint8_t *credential,
    const uint8_t kek[32], vault_item_key *dek, bool writable, legacy_key_fn legacy_key);
steadkey_result key_state_commit(key_domain domain, key_operation op, const uint8_t *credential,
    const uint8_t kek[32], vault_item_key *dek, key_finish finish);
steadkey_result key_state_clear(key_domain domain);
