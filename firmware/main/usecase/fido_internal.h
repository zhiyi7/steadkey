#pragma once
#include "fido.h"

typedef struct {
    passkey_record_context storage;
    vault_item_key body, proof, summary;
} fido_records;

steadkey_result fido_open_records(bool need_pin, fido_records *out);
steadkey_result fido_public_from_row(const passkey_item_data *row, passkey_public_key *out);
void fido_project_account(const passkey_credential_id *id, const passkey_item_data *row,
    const passkey_rp_id_hash *rp, passkey_readonly_summary *out);

static inline passkey_rp_query rp_query(const passkey_rp_id_hash *rp)
{
    return (passkey_rp_query){PASSKEY_RP_ID_HASH, rp ? rp->bytes : NULL, 32};
}
