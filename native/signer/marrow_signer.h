/*
 * libmarrow_signer: the secret-key operations of marrow-signer. The relay does not link it.
 *
 * Every function returns 1 (success), 0 (refused, see each function) or -1 (bad input or
 * internal error). Wrong buffer lengths are bad input. A null pointer is valid only for length 0
 * of a message or of marrow_signer_wipe. The library keeps no pointer after a call returns, and
 * calls on different buffers are thread-safe. The caller owns every key buffer and wipes it.
 *
 * VRF key: the 64 bytes of a cardano-cli VrfSigningKey_PraosVRF (seed, then public key).
 * KES state: the 608 bytes of a cardano-cli KesSigningKey_ed25519_kes_2^6, then the evolution of
 * the key as u32 big-endian, 0 for a new key. The evolution must be below 64.
 */
#ifndef MARROW_SIGNER_H
#define MARROW_SIGNER_H

#include <stddef.h>
#include <stdint.h>

/* Writes the 32-byte public key. 0 if the public half of key does not fit its seed. */
int32_t marrow_signer_vrf_public_key(const uint8_t *key, size_t key_len,
                                     uint8_t *public_key, size_t public_key_len);

/* The certified draft-03 VRF value of message: the 80-byte proof and its 64-byte output. */
int32_t marrow_signer_vrf_prove(const uint8_t *key, size_t key_len,
                                const uint8_t *message, size_t message_len,
                                uint8_t *proof, size_t proof_len,
                                uint8_t *output, size_t output_len);

/* Writes the 32-byte Sum6KES verification key. 0 if the key does not sign under it at its
 * evolution. */
int32_t marrow_signer_kes_public_key(uint8_t *state, size_t state_len,
                                     uint8_t *public_key, size_t public_key_len);

/* Evolves the key by one period and forgets the old one. 0 at the last evolution, 63. */
int32_t marrow_signer_kes_update(uint8_t *state, size_t state_len);

/* The 448-byte Sum6KES signature of message at the evolution of the key. state does not change. */
int32_t marrow_signer_kes_sign(uint8_t *state, size_t state_len,
                               const uint8_t *message, size_t message_len,
                               uint8_t *signature, size_t signature_len);

/* Zeroes a buffer; the compiler cannot remove this write. */
int32_t marrow_signer_wipe(uint8_t *data, size_t len);

/* No core dump, and no ptrace or /proc memory access by other processes of the same user. */
int32_t marrow_signer_seal_process(void);

#endif
