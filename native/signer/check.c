/*
 * Public vectors for libmarrow_signer: bash native/signer/build.sh check
 *
 * VRF draft 03: draft-irtf-cfrg-vrf-03 appendix A.4 (the secret keys are those of RFC 8032
 * section 7.1, TEST 1 to 3), as test/default/vrf_03.c of the pinned libsodium.
 * Sum6KES: input-output-hk/kes 57d2f944 tests/data, made by the Cardano Haskell implementation
 * from the published seed "test string of 32 byte of lenght": key6.bin (the key file format of
 * cardano-cli), key6update1.bin and key6update5.bin (the same key after 1 and 5 updates),
 * key6Sig.bin and key6Sig5.bin (signatures of "test message" at periods 0 and 5).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "marrow_signer.h"

#define KES_STATE 612

static int checks, failures;

static void expect(const char *what, int got, int want) {
    checks++;
    if (got != want) {
        failures++;
        fprintf(stderr, "FAIL %s: got %d, want %d\n", what, got, want);
    }
}

/* Writes the bytes of a hex string into out, which must have room for them. */
static size_t hex(const char *text, uint8_t *out) {
    size_t len = strlen(text) / 2;
    for (size_t i = 0; i < len; i++) {
        unsigned value;
        if (sscanf(text + 2 * i, "%2x", &value) != 1) {
            fprintf(stderr, "bad hex\n");
            exit(2);
        }
        out[i] = (uint8_t)value;
    }
    return len;
}

static int equals(const uint8_t *got, const char *want_hex) {
    uint8_t want[1024];
    size_t len = hex(want_hex, want);
    return memcmp(got, want, len) == 0;
}

static const char *const vrf_vectors[][5] = {
    /* seed, public key, message, proof, output */
    {"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "b6b4699f87d56126c9117a7da55bd0085246f4c56dbc95d20172612e9d38e8d7"
     "ca65e573a126ed88d4e30a46f80a666854d675cf3ba81de0de043c3774f06156"
     "0f55edc256a787afe701677c0f602900",
     "5b49b554d05c0cd5a5325376b3387de59d924fd1e13ded44648ab33c21349a60"
     "3f25b84ec5ed887995b33da5e3bfcb87cd2f64521c4c62cf825cffabbe5d31cc"},
    {"4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "ae5b66bdf04b4c010bfe32b2fc126ead2107b697634f6f7337b9bff8785ee111"
     "200095ece87dde4dbe87343f6df3b107d91798c8a7eb1245d3bb9c5aafb09335"
     "8c13e6ae1111a55717e895fd15f99f07",
     "94f4487e1b2fec954309ef1289ecb2e15043a2461ecc7b2ae7d4470607ef82eb"
     "1cfa97d84991fe4a7bfdfd715606bc27e2967a6c557cfb5875879b671740b7d8"},
    {"c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "dfa2cba34b611cc8c833a6ea83b8eb1bb5e2ef2dd1b0c481bc42ff36ae7847f6"
     "ab52b976cfd5def172fa412defde270c8b8bdfbaae1c7ece17d9833b1bcf3106"
     "4fff78ef493f820055b561ece45e1009",
     "2031837f582cd17a9af9e0c7ef5a6540e3453ed894b62c293686ca3c1e319dde"
     "9d0aa489a4b59a9594fc2328bc3deff3c8a0929a369a72b1180a596e016b5ded"},
};

static void check_vrf(void) {
    for (size_t i = 0; i < 3; i++) {
        uint8_t secret[64], public_key[32], message[8], proof[80], output[64];
        hex(vrf_vectors[i][0], secret);
        hex(vrf_vectors[i][1], secret + 32);
        size_t message_len = hex(vrf_vectors[i][2], message);
        expect("vrf public key",
               marrow_signer_vrf_public_key(secret, 64, public_key, 32), 1);
        expect("vrf public key bytes", equals(public_key, vrf_vectors[i][1]), 1);
        expect("vrf prove",
               marrow_signer_vrf_prove(secret, 64, message, message_len, proof, 80, output, 64), 1);
        expect("vrf proof bytes", equals(proof, vrf_vectors[i][3]), 1);
        expect("vrf output bytes", equals(output, vrf_vectors[i][4]), 1);

        secret[32] ^= 1;
        expect("vrf public half of another seed",
               marrow_signer_vrf_public_key(secret, 64, public_key, 32), 0);
        expect("vrf short key",
               marrow_signer_vrf_public_key(secret, 63, public_key, 32), -1);
        expect("vrf short proof",
               marrow_signer_vrf_prove(secret, 64, message, message_len, proof, 79, output, 64), -1);
        expect("vrf null message",
               marrow_signer_vrf_prove(secret, 64, NULL, 1, proof, 80, output, 64), -1);
    }
}

static const char kes_key[] =
        "3b6ba22c41839fc27fdf4e42ae9c75c0bb7f2f41ef69003692b3203b6b678598"
        "ba07fad4876a7094e1f081051040da432fd22cababd3ebf77332fb25b624f973"
        "1bf4bacb1be6ac5ff6a2ba1f9a3a8332425e09c2018b9da013c9b46ae1a4b690"
        "f9324acf6b44db26de96dd82e258a0b19f812a1813284955e63fdbb4c8ecf971"
        "8af95e8b0da95d172e749ead8dc4828fc5607723f3e7611762d46f8723555920"
        "a0448a6a090bbf65c1052e3995b5ee749626ab5a2484f7d767e75e2da828af97"
        "e326e7889f40372c9bf7c422ce4f039de181e5354d26abbd82c8cae63e66ed43"
        "473c46e066829bb6c19c956d83c4ef1a1d83949b39d16e28523030eb1b1adfcf"
        "68c6febced18af77a204d79b570bc425f9f3b1f68c369f8270a9ce97ab124e6e"
        "1ce29b709e4e4512a9db6bb7f8517c7c4c9b3aa0cbb516a128213b53c237172c"
        "0abc61518b7113d686520c4c3216a273f6f2a1b0bb653cc96478e74db520a058"
        "ef212dd8e22cfa42d3a6048250603c7f743d15886fb60ff22407a37b1a66311c"
        "97480108d12e8c8c278afcb368e61a57df16e94594246f9f3edbc4c4461ac662"
        "095ed01b1c3bdcf5b17055e8939283aad504f63ec0b6c29b4e7c5864df47815a"
        "dfce87cddaeda4f313f5b91fe4e8dc13fb889d42bf04ca64cbeca3e5e71ab683"
        "41f2ea1e2f71a5bffd9756aefc230f1aad4381072bac475611ff3d64f9a6cfb5"
        "e78d6e26974a438f1376e3339d92f4e7e54944fa9e6e4f3f8c9b7ed1b46bbed1"
        "0b318353c6c6ffc2b27907bb5118f52d9b6031e4f6e69d62d208553e35c099a9"
        "4c1665a7ebaccd3378175bc5490d9d5b414d66f1565909492ed415cbf6d7a35e";
static const char kes_key_1[] =
        "ba07fad4876a7094e1f081051040da432fd22cababd3ebf77332fb25b624f973"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "1bf4bacb1be6ac5ff6a2ba1f9a3a8332425e09c2018b9da013c9b46ae1a4b690"
        "f9324acf6b44db26de96dd82e258a0b19f812a1813284955e63fdbb4c8ecf971"
        "8af95e8b0da95d172e749ead8dc4828fc5607723f3e7611762d46f8723555920"
        "a0448a6a090bbf65c1052e3995b5ee749626ab5a2484f7d767e75e2da828af97"
        "e326e7889f40372c9bf7c422ce4f039de181e5354d26abbd82c8cae63e66ed43"
        "473c46e066829bb6c19c956d83c4ef1a1d83949b39d16e28523030eb1b1adfcf"
        "68c6febced18af77a204d79b570bc425f9f3b1f68c369f8270a9ce97ab124e6e"
        "1ce29b709e4e4512a9db6bb7f8517c7c4c9b3aa0cbb516a128213b53c237172c"
        "0abc61518b7113d686520c4c3216a273f6f2a1b0bb653cc96478e74db520a058"
        "ef212dd8e22cfa42d3a6048250603c7f743d15886fb60ff22407a37b1a66311c"
        "97480108d12e8c8c278afcb368e61a57df16e94594246f9f3edbc4c4461ac662"
        "095ed01b1c3bdcf5b17055e8939283aad504f63ec0b6c29b4e7c5864df47815a"
        "dfce87cddaeda4f313f5b91fe4e8dc13fb889d42bf04ca64cbeca3e5e71ab683"
        "41f2ea1e2f71a5bffd9756aefc230f1aad4381072bac475611ff3d64f9a6cfb5"
        "e78d6e26974a438f1376e3339d92f4e7e54944fa9e6e4f3f8c9b7ed1b46bbed1"
        "0b318353c6c6ffc2b27907bb5118f52d9b6031e4f6e69d62d208553e35c099a9"
        "4c1665a7ebaccd3378175bc5490d9d5b414d66f1565909492ed415cbf6d7a35e";
static const char kes_key_5[] =
        "01cca7e53a4e36d2ed7ae89cc554442f9f5657de92e061263e170da9f130c57b"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "a883cc98300eedfe34f2ba1fb4469cd17a583148d88966c912c3688664c4763d"
        "2f02a20af2b53a534eb90a6c939d22be18f72190100d8cad89d1959cef516e71"
        "deee08199bca4b9b8561dd27f9dd9ca42089f79b41e1ac8e29d4134459c2d160"
        "ac6c5803c8f822072548bfa5e7245474c056a6a610a1ac389e4a12fc788e65a9"
        "ea3d8ad90313fa5749b566f8787552b970bbe9d98d4870839fbe681b68fd1d9c"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "68c6febced18af77a204d79b570bc425f9f3b1f68c369f8270a9ce97ab124e6e"
        "1ce29b709e4e4512a9db6bb7f8517c7c4c9b3aa0cbb516a128213b53c237172c"
        "0abc61518b7113d686520c4c3216a273f6f2a1b0bb653cc96478e74db520a058"
        "ef212dd8e22cfa42d3a6048250603c7f743d15886fb60ff22407a37b1a66311c"
        "97480108d12e8c8c278afcb368e61a57df16e94594246f9f3edbc4c4461ac662"
        "095ed01b1c3bdcf5b17055e8939283aad504f63ec0b6c29b4e7c5864df47815a"
        "dfce87cddaeda4f313f5b91fe4e8dc13fb889d42bf04ca64cbeca3e5e71ab683"
        "41f2ea1e2f71a5bffd9756aefc230f1aad4381072bac475611ff3d64f9a6cfb5"
        "e78d6e26974a438f1376e3339d92f4e7e54944fa9e6e4f3f8c9b7ed1b46bbed1"
        "0b318353c6c6ffc2b27907bb5118f52d9b6031e4f6e69d62d208553e35c099a9"
        "4c1665a7ebaccd3378175bc5490d9d5b414d66f1565909492ed415cbf6d7a35e";
static const char kes_signature_0[] =
        "bfc5aacd9410f03b877630578c1779db6388fa1441553408f2bc7347ffdd9885"
        "f512e10b92a735935dd9fc631f2a598009770eab72a6926aea089ab6e8a11d07"
        "1bf4bacb1be6ac5ff6a2ba1f9a3a8332425e09c2018b9da013c9b46ae1a4b690"
        "f9324acf6b44db26de96dd82e258a0b19f812a1813284955e63fdbb4c8ecf971"
        "a0448a6a090bbf65c1052e3995b5ee749626ab5a2484f7d767e75e2da828af97"
        "e326e7889f40372c9bf7c422ce4f039de181e5354d26abbd82c8cae63e66ed43"
        "68c6febced18af77a204d79b570bc425f9f3b1f68c369f8270a9ce97ab124e6e"
        "1ce29b709e4e4512a9db6bb7f8517c7c4c9b3aa0cbb516a128213b53c237172c"
        "ef212dd8e22cfa42d3a6048250603c7f743d15886fb60ff22407a37b1a66311c"
        "97480108d12e8c8c278afcb368e61a57df16e94594246f9f3edbc4c4461ac662"
        "dfce87cddaeda4f313f5b91fe4e8dc13fb889d42bf04ca64cbeca3e5e71ab683"
        "41f2ea1e2f71a5bffd9756aefc230f1aad4381072bac475611ff3d64f9a6cfb5"
        "0b318353c6c6ffc2b27907bb5118f52d9b6031e4f6e69d62d208553e35c099a9"
        "4c1665a7ebaccd3378175bc5490d9d5b414d66f1565909492ed415cbf6d7a35e";
static const char kes_signature_5[] =
        "b639087e56dbdfcae8ebda18dabd7775987439b96e694282656d95ccd9c31211"
        "d6eccbcba0124ee6989c92ba4f42b527b3b30926db49fdfdbc9a740058b9b703"
        "a883cc98300eedfe34f2ba1fb4469cd17a583148d88966c912c3688664c4763d"
        "2f02a20af2b53a534eb90a6c939d22be18f72190100d8cad89d1959cef516e71"
        "ac6c5803c8f822072548bfa5e7245474c056a6a610a1ac389e4a12fc788e65a9"
        "ea3d8ad90313fa5749b566f8787552b970bbe9d98d4870839fbe681b68fd1d9c"
        "68c6febced18af77a204d79b570bc425f9f3b1f68c369f8270a9ce97ab124e6e"
        "1ce29b709e4e4512a9db6bb7f8517c7c4c9b3aa0cbb516a128213b53c237172c"
        "ef212dd8e22cfa42d3a6048250603c7f743d15886fb60ff22407a37b1a66311c"
        "97480108d12e8c8c278afcb368e61a57df16e94594246f9f3edbc4c4461ac662"
        "dfce87cddaeda4f313f5b91fe4e8dc13fb889d42bf04ca64cbeca3e5e71ab683"
        "41f2ea1e2f71a5bffd9756aefc230f1aad4381072bac475611ff3d64f9a6cfb5"
        "0b318353c6c6ffc2b27907bb5118f52d9b6031e4f6e69d62d208553e35c099a9"
        "4c1665a7ebaccd3378175bc5490d9d5b414d66f1565909492ed415cbf6d7a35e";
/* BLAKE2b-256 of the two top public keys, the last 64 bytes of the key. */
static const char kes_root[] =
    "9b527f5907bd9ba20956d5b1db91d679b666b0c7e4c3a336eb6165ac58f99501";

static void check_kes(void) {
    uint8_t *state = calloc(1, KES_STATE), *before = malloc(KES_STATE);
    uint8_t public_key[32], signature[448];
    const uint8_t *message = (const uint8_t *)"test message";
    size_t message_len = strlen("test message");
    if (!state || !before) {
        perror("malloc");
        exit(2);
    }
    hex(kes_key, state);
    memcpy(before, state, KES_STATE);
    expect("kes public key", marrow_signer_kes_public_key(state, KES_STATE, public_key, 32), 1);
    expect("kes public key bytes", equals(public_key, kes_root), 1);
    expect("kes sign 0",
           marrow_signer_kes_sign(state, KES_STATE, message, message_len, signature, 448), 1);
    expect("kes signature 0", equals(signature, kes_signature_0), 1);
    expect("kes sign keeps the key", memcmp(state, before, KES_STATE) == 0, 1);

    expect("kes update", marrow_signer_kes_update(state, KES_STATE), 1);
    expect("kes key after 1 update", equals(state, kes_key_1), 1);
    expect("kes evolution 1", memcmp(state + 608, "\0\0\0\1", 4) == 0, 1);
    for (int i = 0; i < 4; i++)
        expect("kes update", marrow_signer_kes_update(state, KES_STATE), 1);
    expect("kes key after 5 updates", equals(state, kes_key_5), 1);
    expect("kes public key after 5 updates",
           marrow_signer_kes_public_key(state, KES_STATE, public_key, 32), 1);
    expect("kes public key stays", equals(public_key, kes_root), 1);
    expect("kes sign 5",
           marrow_signer_kes_sign(state, KES_STATE, message, message_len, signature, 448), 1);
    expect("kes signature 5", equals(signature, kes_signature_5), 1);

    for (int i = 5; i < 63; i++)
        expect("kes update", marrow_signer_kes_update(state, KES_STATE), 1);
    expect("kes public key at 63",
           marrow_signer_kes_public_key(state, KES_STATE, public_key, 32), 1);
    expect("kes update at the last evolution", marrow_signer_kes_update(state, KES_STATE), 0);
    expect("kes evolution stays 63", memcmp(state + 608, "\0\0\0?", 4) == 0, 1);

    /* The key of period 0 does not sign as the key of period 1. */
    hex(kes_key, state);
    memcpy(state + 608, "\0\0\0\1", 4);
    expect("kes wrong evolution", marrow_signer_kes_public_key(state, KES_STATE, public_key, 32), 0);
    memcpy(state + 608, "\0\0\0@", 4);
    expect("kes evolution 64", marrow_signer_kes_public_key(state, KES_STATE, public_key, 32), -1);
    expect("kes short state", marrow_signer_kes_update(state, KES_STATE - 1), -1);
    expect("kes null state", marrow_signer_kes_update(NULL, KES_STATE), -1);
    memset(state + 608, 0, 4);
    expect("kes short signature",
           marrow_signer_kes_sign(state, KES_STATE, message, message_len, signature, 447), -1);

    expect("wipe", marrow_signer_wipe(state, KES_STATE), 1);
    memset(before, 0, KES_STATE);
    expect("wiped", memcmp(state, before, KES_STATE) == 0, 1);
    expect("wipe nothing", marrow_signer_wipe(NULL, 0), 1);
    expect("wipe null", marrow_signer_wipe(NULL, 1), -1);
    free(state);
    free(before);
}

int main(void) {
    check_vrf();
    check_kes();
    expect("seal", marrow_signer_seal_process(), 1);
    printf("libmarrow_signer: %d checks, %d failures\n", checks, failures);
    return failures != 0;
}
