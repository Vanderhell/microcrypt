#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "mcrypt.h"

/* Fixed buffers keep malformed fuzz inputs bounded and allocation-free. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint8_t key[16] = {0};
    uint8_t nonce[12] = {0};
    uint8_t aad[512] = {0};
    uint8_t plain[2048] = {0};
    uint8_t cipher[2048];
    uint8_t recovered[2048];
    uint8_t in_place[2048];
    uint8_t tag[16];
    mcrypt_aes128_t aes;
    size_t cursor = 0u;
    size_t aad_len;
    size_t plain_len;
    size_t i;

    if (size < 32u) {
        return 0;
    }
    memcpy(key, data + cursor, sizeof key); cursor += sizeof key;
    memcpy(nonce, data + cursor, sizeof nonce); cursor += sizeof nonce;
    aad_len = (((size_t)data[cursor] << 8u) | (size_t)data[cursor + 1u]) % (sizeof aad + 1u);
    cursor += 2u;
    plain_len = (((size_t)data[cursor] << 8u) | (size_t)data[cursor + 1u]) % (sizeof plain + 1u);
    cursor += 2u;
    for (i = 0u; i < aad_len && cursor < size; ++i) { aad[i] = data[cursor++]; }
    for (i = 0u; i < plain_len && cursor < size; ++i) { plain[i] = data[cursor++]; }
    if (mcrypt_aes128_init(&aes, key) != MCRYPT_OK ||
        mcrypt_aes128_gcm_encrypt(&aes, nonce, aad, aad_len, plain, plain_len, cipher, tag) != MCRYPT_OK ||
        mcrypt_aes128_gcm_decrypt(&aes, nonce, aad, aad_len, cipher, plain_len, tag, recovered) != MCRYPT_OK ||
        memcmp(plain, recovered, plain_len) != 0) {
        __builtin_trap();
    }
    /* One deterministic authenticated-input mutation per input. */
    switch ((cursor < size) ? data[cursor] % 5u : 0u) {
    case 0u: tag[0] ^= 1u; break;
    case 1u: nonce[0] ^= 1u; break;
    case 2u: if (aad_len != 0u) { aad[0] ^= 1u; } else { tag[0] ^= 1u; } break;
    case 3u: if (plain_len != 0u) { cipher[0] ^= 1u; } else { tag[0] ^= 1u; } break;
    default: key[0] ^= 1u; (void)mcrypt_aes128_init(&aes, key); break;
    }
    memset(recovered, 0xa5, plain_len);
    if (mcrypt_aes128_gcm_decrypt(&aes, nonce, aad, aad_len, cipher, plain_len, tag, recovered) != MCRYPT_ERR_AUTH_FAILED) {
        __builtin_trap();
    }
    for (i = 0u; i < plain_len; ++i) { if (recovered[i] != 0u) { __builtin_trap(); } }
    memcpy(in_place, cipher, plain_len);
    if (mcrypt_aes128_gcm_decrypt(&aes, nonce, aad, aad_len, in_place, plain_len, tag, in_place) != MCRYPT_ERR_AUTH_FAILED ||
        memcmp(in_place, cipher, plain_len) != 0) { __builtin_trap(); }
    return 0;
}
