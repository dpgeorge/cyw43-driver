// Test the host SAE implementation (src/cyw43_sae.c).

#include <stdio.h>
#include <string.h>

#include "src/cyw43_sae.h"

// IEEE Std 802.11-2020, Annex J.10, as also used by hostapd's module tests.
static const uint8_t vec_addr1[6] = { 0x4d, 0x3f, 0x2f, 0xff, 0xe3, 0x87 };
static const uint8_t vec_addr2[6] = { 0xa5, 0xd8, 0xaa, 0x95, 0x8e, 0x3c };
static const char vec_password[] = "mekmitasdigoat";

static const uint8_t vec_rand[32] = {
    0x99, 0x24, 0x65, 0xfd, 0x3d, 0xaa, 0x3c, 0x60, 0xaa, 0x65, 0x65, 0xb7, 0xf6, 0x2a, 0x2a, 0x7f,
    0x2e, 0x12, 0xdd, 0x12, 0xf1, 0x98, 0xfa, 0xf4, 0xfb, 0xed, 0x89, 0xd7, 0xff, 0x1a, 0xce, 0x94,
};

static const uint8_t vec_mask[32] = {
    0x95, 0x07, 0xa9, 0x0f, 0x77, 0x7a, 0x04, 0x4d, 0x6a, 0x08, 0x30, 0xb9, 0x1e, 0xa3, 0xd5, 0xdd,
    0x70, 0xbe, 0xce, 0x44, 0xe1, 0xac, 0xff, 0xb8, 0x69, 0x83, 0xb5, 0xe1, 0xbf, 0x9f, 0xb3, 0x22,
};

static const uint8_t vec_local_commit[98] = {
    0x13, 0x00, 0x2e, 0x2c, 0x0f, 0x0d, 0xb5, 0x24, 0x40, 0xad, 0x14, 0x6d, 0x96, 0x71, 0x14, 0xce,
    0x00, 0x5c, 0xe1, 0xea, 0xb0, 0xaa, 0x2c, 0x2e, 0x5c, 0x28, 0x71, 0xb7, 0x74, 0xf6, 0xc2, 0x57,
    0x5c, 0x65, 0xd5, 0xad, 0x9e, 0x00, 0x82, 0x97, 0x07, 0xaa, 0x36, 0xba, 0x8b, 0x85, 0x97, 0x38,
    0xfc, 0x96, 0x1d, 0x08, 0x24, 0x35, 0x05, 0xf4, 0x7c, 0x03, 0x53, 0x76, 0xd7, 0xac, 0x4b, 0xc8,
    0xd7, 0xb9, 0x50, 0x83, 0xbf, 0x43, 0x82, 0x7d, 0x0f, 0xc3, 0x1e, 0xd7, 0x78, 0xdd, 0x36, 0x71,
    0xfd, 0x21, 0xa4, 0x6d, 0x10, 0x91, 0xd6, 0x4b, 0x6f, 0x9a, 0x1e, 0x12, 0x72, 0x62, 0x13, 0x25,
    0xdb, 0xe1,
};

static const uint8_t vec_peer_commit[98] = {
    0x13, 0x00, 0x59, 0x1b, 0x96, 0xf3, 0x39, 0x7f, 0xb9, 0x45, 0x10, 0x08, 0x48, 0xe7, 0xb5, 0x50,
    0x54, 0x3b, 0x67, 0x20, 0xd8, 0x83, 0x37, 0xee, 0x93, 0xfc, 0x49, 0xfd, 0x6d, 0xf7, 0xe0, 0x8b,
    0x52, 0x23, 0xe7, 0x1b, 0x9b, 0xb0, 0x48, 0xd3, 0x87, 0x3f, 0x20, 0x55, 0x69, 0x53, 0xa9, 0x6c,
    0x91, 0x53, 0x6f, 0xd8, 0xee, 0x6c, 0xa9, 0xb4, 0xa6, 0x8a, 0x14, 0x8b, 0x05, 0x6a, 0x90, 0x9b,
    0xe0, 0x3e, 0x83, 0xae, 0x20, 0x8f, 0x60, 0xf8, 0xef, 0x55, 0x37, 0x85, 0x80, 0x74, 0xdb, 0x06,
    0x68, 0x70, 0x32, 0x39, 0x98, 0x62, 0x99, 0x9b, 0x51, 0x1e, 0x0a, 0x15, 0x52, 0xa5, 0xfe, 0xa3,
    0x17, 0xc2,
};

static const uint8_t vec_kck[32] = {
    0x1e, 0x73, 0x3f, 0x6d, 0x9b, 0xd5, 0x32, 0x56, 0x28, 0x73, 0x04, 0x33, 0x88, 0x31, 0xb0, 0x9a,
    0x39, 0x40, 0x6d, 0x12, 0x10, 0x17, 0x07, 0x3a, 0x5c, 0x30, 0xdb, 0x36, 0xf3, 0x6c, 0xb8, 0x1a,
};

static const uint8_t vec_pmk[32] = {
    0x4e, 0x4d, 0xfa, 0xb1, 0xa2, 0xdd, 0x8a, 0xc1, 0xa9, 0x17, 0x90, 0xf9, 0x53, 0xfa, 0xaa, 0x45,
    0x2a, 0xe5, 0xc6, 0x87, 0x3a, 0xb7, 0x5b, 0x63, 0x60, 0x5b, 0xa6, 0x63, 0xf8, 0xa7, 0xfe, 0x59,
};

static const uint8_t vec_pmkid[16] = {
    0x87, 0x47, 0xa6, 0x00, 0xee, 0xa3, 0xf9, 0xf2, 0x24, 0x75, 0xdf, 0x58, 0xca, 0x1e, 0x54, 0x98,
};

// A deterministic random number generator, so the test output is repeatable.
// Hash-to-element password element, from hostapd's module tests (sae_tests): group 19, SSID
// "byteme", password "mekmitasdigoat", identifier "psk4internet".
static const char vec_h2e_ssid[] = "byteme";
static const char vec_h2e_identifier[] = "psk4internet";
static const uint8_t vec_h2e_addr1[6] = { 0x00, 0x09, 0x5b, 0x66, 0xec, 0x1e };
static const uint8_t vec_h2e_addr2[6] = { 0x00, 0x0b, 0x6b, 0xd9, 0x02, 0x46 };
static const uint8_t vec_h2e_pwe[64] = {
    0xc9, 0x30, 0x49, 0xb9, 0xe6, 0x40, 0x00, 0xf8, 0x48, 0x20, 0x16, 0x49, 0xe9, 0x99, 0xf2, 0xb5,
    0xc2, 0x2d, 0xea, 0x69, 0xb5, 0x63, 0x2c, 0x9d, 0xf4, 0xd6, 0x33, 0xb8, 0xaa, 0x1f, 0x6c, 0x1e,
    0x73, 0x63, 0x4e, 0x94, 0xb5, 0x3d, 0x82, 0xe7, 0x38, 0x3a, 0x8d, 0x25, 0x81, 0x99, 0xd9, 0xdc,
    0x1a, 0x5e, 0xe8, 0x26, 0x9d, 0x06, 0x03, 0x82, 0xcc, 0xbf, 0x33, 0xe6, 0x14, 0xff, 0x59, 0xa0,
};

static int test_rng(void *ctx, unsigned char *buf, size_t len) {
    uint32_t *state = ctx;
    for (size_t i = 0; i < len; ++i) {
        *state ^= *state << 13;
        *state ^= *state >> 17;
        *state ^= *state << 5;
        buf[i] = *state >> 24;
    }
    return 0;
}

static void check(const char *name, int ok) {
    printf("%s: %s\n", name, ok ? "ok" : "FAIL");
}

static void test_vectors(void) {
    printf("# Annex J.10 test vectors\n");
    uint32_t rng_state = 1;
    cyw43_sae_t sae;
    uint8_t buf[CYW43_SAE_COMMIT_LEN];
    check("init", cyw43_sae_init(&sae, test_rng, &rng_state) == 0);
    check("derive pwe", cyw43_sae_derive_pwe(&sae, vec_addr1, vec_addr2,
        (const uint8_t *)vec_password, strlen(vec_password)) == 0);
    check("set commit", cyw43_sae_set_commit(&sae, vec_rand, vec_mask) == 0);
    size_t n = cyw43_sae_write_commit(&sae, buf, NULL, 0);
    check("commit", n == sizeof(vec_local_commit) && memcmp(buf, vec_local_commit, n) == 0);
    check("process peer commit", cyw43_sae_process_commit(&sae, vec_peer_commit, sizeof(vec_peer_commit)) == CYW43_SAE_STATUS_SUCCESS);
    check("kck", memcmp(sae.kck, vec_kck, sizeof(vec_kck)) == 0);
    check("pmk", memcmp(sae.pmk, vec_pmk, sizeof(vec_pmk)) == 0);
    check("pmkid", memcmp(sae.pmkid, vec_pmkid, sizeof(vec_pmkid)) == 0);

    // The random values used for blinding must not change the password element.
    int same = 1;
    for (uint32_t seed = 2; seed < 10; ++seed) {
        cyw43_sae_t sae2;
        uint32_t rng_state2 = seed * 0x10001;
        cyw43_sae_init(&sae2, test_rng, &rng_state2);
        same &= cyw43_sae_derive_pwe(&sae2, vec_addr1, vec_addr2,
            (const uint8_t *)vec_password, strlen(vec_password)) == 0
            && mbedtls_ecp_point_cmp(&sae.pwe, &sae2.pwe) == 0;
        cyw43_sae_deinit(&sae2);
    }
    check("pwe independent of rng", same);

    cyw43_sae_deinit(&sae);
}

static int pwe_is(cyw43_sae_t *sae, const uint8_t *xy) {
    uint8_t bin[65];
    size_t olen;
    return mbedtls_ecp_point_write_binary(&sae->grp, &sae->pwe, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, bin, sizeof(bin)) == 0
           && olen == 65 && memcmp(bin + 1, xy, 64) == 0;
}

static void test_h2e_vectors(void) {
    printf("# hash-to-element test vectors\n");
    uint32_t rng_state = 1;
    cyw43_sae_t sae;
    check("init", cyw43_sae_init(&sae, test_rng, &rng_state) == 0);
    check("derive pwe", cyw43_sae_derive_pwe_h2e(&sae, vec_h2e_addr1, vec_h2e_addr2,
        (const uint8_t *)vec_h2e_ssid, strlen(vec_h2e_ssid), (const uint8_t *)vec_password, strlen(vec_password),
        (const uint8_t *)vec_h2e_identifier, strlen(vec_h2e_identifier)) == 0);
    check("pwe", pwe_is(&sae, vec_h2e_pwe));
    check("h2e set", sae.h2e);
    cyw43_sae_deinit(&sae);

    // The order of the addresses and the random values don't matter.
    rng_state = 77;
    cyw43_sae_init(&sae, test_rng, &rng_state);
    cyw43_sae_derive_pwe_h2e(&sae, vec_h2e_addr2, vec_h2e_addr1,
        (const uint8_t *)vec_h2e_ssid, strlen(vec_h2e_ssid), (const uint8_t *)vec_password, strlen(vec_password),
        (const uint8_t *)vec_h2e_identifier, strlen(vec_h2e_identifier));
    check("pwe with addresses swapped", pwe_is(&sae, vec_h2e_pwe));
    cyw43_sae_deinit(&sae);

    // Without the identifier, or with another SSID, the element is different.
    cyw43_sae_init(&sae, test_rng, &rng_state);
    cyw43_sae_derive_pwe_h2e(&sae, vec_h2e_addr1, vec_h2e_addr2,
        (const uint8_t *)vec_h2e_ssid, strlen(vec_h2e_ssid), (const uint8_t *)vec_password, strlen(vec_password), NULL, 0);
    check("identifier matters", !pwe_is(&sae, vec_h2e_pwe) && mbedtls_ecp_check_pubkey(&sae.grp, &sae.pwe) == 0);
    cyw43_sae_deinit(&sae);
    cyw43_sae_init(&sae, test_rng, &rng_state);
    cyw43_sae_derive_pwe_h2e(&sae, vec_h2e_addr1, vec_h2e_addr2,
        (const uint8_t *)"byteMe", 6, (const uint8_t *)vec_password, strlen(vec_password),
        (const uint8_t *)vec_h2e_identifier, strlen(vec_h2e_identifier));
    check("ssid matters", !pwe_is(&sae, vec_h2e_pwe) && mbedtls_ecp_check_pubkey(&sae.grp, &sae.pwe) == 0);
    cyw43_sae_deinit(&sae);

    // Many passwords give valid elements (exercises both SSWU branches and both roots).
    int all_ok = 1;
    for (int i = 0; i < 40; ++i) {
        char pw[16];
        snprintf(pw, sizeof(pw), "password-%d", i);
        cyw43_sae_init(&sae, test_rng, &rng_state);
        all_ok &= cyw43_sae_derive_pwe_h2e(&sae, vec_h2e_addr1, vec_h2e_addr2,
            (const uint8_t *)vec_h2e_ssid, strlen(vec_h2e_ssid), (const uint8_t *)pw, strlen(pw), NULL, 0) == 0
            && mbedtls_ecp_check_pubkey(&sae.grp, &sae.pwe) == 0;
        cyw43_sae_deinit(&sae);
    }
    check("40 passwords give valid elements", all_ok);

    cyw43_sae_init(&sae, test_rng, &rng_state);
    check("empty password rejected", cyw43_sae_derive_pwe_h2e(&sae, vec_h2e_addr1, vec_h2e_addr2,
        (const uint8_t *)vec_h2e_ssid, strlen(vec_h2e_ssid), (const uint8_t *)"", 0, NULL, 0) != 0);
    cyw43_sae_deinit(&sae);
}

static int derive_pwe(cyw43_sae_t *sae, int h2e, const uint8_t *own, const uint8_t *peer, const char *password) {
    if (h2e) {
        return cyw43_sae_derive_pwe_h2e(sae, own, peer, (const uint8_t *)"PICO-SEC_WPA3", 13,
            (const uint8_t *)password, strlen(password), NULL, 0);
    }
    return cyw43_sae_derive_pwe(sae, own, peer, (const uint8_t *)password, strlen(password));
}

// Run a full exchange between two instances, as a station and an AP would.
static void test_exchange(const char *label, int h2e_a, int h2e_b, const char *password_a, const char *password_b, int expect_match) {
    printf("# exchange: %s\n", label);
    static const uint8_t addr_a[6] = { 0x80, 0x99, 0x9b, 0xd9, 0xee, 0x7f };
    static const uint8_t addr_b[6] = { 0x02, 0x20, 0x25, 0xc4, 0xcc, 0x7c };
    uint32_t rng_a = 0x12345678, rng_b = 0x9abcdef0;
    cyw43_sae_t a, b;
    uint8_t commit_a[CYW43_SAE_COMMIT_LEN], commit_b[CYW43_SAE_COMMIT_LEN];
    uint8_t confirm_a[CYW43_SAE_CONFIRM_LEN], confirm_b[CYW43_SAE_CONFIRM_LEN];

    check("init", cyw43_sae_init(&a, test_rng, &rng_a) == 0 && cyw43_sae_init(&b, test_rng, &rng_b) == 0);
    check("derive pwe", derive_pwe(&a, h2e_a, addr_a, addr_b, password_a) == 0
        && derive_pwe(&b, h2e_b, addr_b, addr_a, password_b) == 0);
    check("pwe matches", (mbedtls_ecp_point_cmp(&a.pwe, &b.pwe) == 0) == expect_match);
    check("generate commits", cyw43_sae_generate_commit(&a) == 0 && cyw43_sae_generate_commit(&b) == 0);
    check("write commits", cyw43_sae_write_commit(&a, commit_a, NULL, 0) == CYW43_SAE_COMMIT_LEN
        && cyw43_sae_write_commit(&b, commit_b, NULL, 0) == CYW43_SAE_COMMIT_LEN);
    check("process commits", cyw43_sae_process_commit(&a, commit_b, sizeof(commit_b)) == CYW43_SAE_STATUS_SUCCESS
        && cyw43_sae_process_commit(&b, commit_a, sizeof(commit_a)) == CYW43_SAE_STATUS_SUCCESS);
    check("pmk matches", (memcmp(a.pmk, b.pmk, CYW43_SAE_PMK_LEN) == 0) == expect_match);
    check("pmkid matches", memcmp(a.pmkid, b.pmkid, CYW43_SAE_PMKID_LEN) == 0);
    check("write confirms", cyw43_sae_write_confirm(&a, confirm_a) == CYW43_SAE_CONFIRM_LEN
        && cyw43_sae_write_confirm(&b, confirm_b) == CYW43_SAE_CONFIRM_LEN);
    check("send-confirm is 1", confirm_a[0] == 1 && confirm_a[1] == 0);
    int status_a = cyw43_sae_check_confirm(&a, confirm_b, sizeof(confirm_b));
    int status_b = cyw43_sae_check_confirm(&b, confirm_a, sizeof(confirm_a));
    if (expect_match) {
        check("confirms accepted", status_a == CYW43_SAE_STATUS_SUCCESS && status_b == CYW43_SAE_STATUS_SUCCESS);
    } else {
        check("confirms rejected", status_a == CYW43_SAE_STATUS_UNSPECIFIED_FAILURE && status_b == CYW43_SAE_STATUS_UNSPECIFIED_FAILURE);
    }

    // A changed confirm must be rejected.
    confirm_b[10] ^= 1;
    check("bad confirm rejected", cyw43_sae_check_confirm(&a, confirm_b, sizeof(confirm_b)) == CYW43_SAE_STATUS_UNSPECIFIED_FAILURE);

    cyw43_sae_deinit(&a);
    cyw43_sae_deinit(&b);
}

static void test_bad_commits(void) {
    printf("# bad commits\n");
    uint32_t rng_state = 2;
    cyw43_sae_t sae;
    uint8_t buf[CYW43_SAE_COMMIT_LEN + 8];
    cyw43_sae_init(&sae, test_rng, &rng_state);
    cyw43_sae_derive_pwe(&sae, vec_addr1, vec_addr2, (const uint8_t *)vec_password, strlen(vec_password));
    cyw43_sae_set_commit(&sae, vec_rand, vec_mask);

    memcpy(buf, vec_peer_commit, sizeof(vec_peer_commit));
    buf[0] = 20;
    check("group 20", cyw43_sae_process_commit(&sae, buf, sizeof(vec_peer_commit)) == CYW43_SAE_STATUS_UNSUPP_FINITE_CYCLIC_GROUP);

    check("truncated", cyw43_sae_process_commit(&sae, vec_peer_commit, sizeof(vec_peer_commit) - 1) == CYW43_SAE_STATUS_UNSPECIFIED_FAILURE);

    memcpy(buf, vec_peer_commit, sizeof(vec_peer_commit));
    memset(buf + 2, 0, 32);
    buf[2 + 31] = 1;
    check("scalar 1", cyw43_sae_process_commit(&sae, buf, sizeof(vec_peer_commit)) == CYW43_SAE_STATUS_UNSPECIFIED_FAILURE);

    memcpy(buf, vec_peer_commit, sizeof(vec_peer_commit));
    mbedtls_mpi_write_binary(&sae.grp.N, buf + 2, 32);
    check("scalar r", cyw43_sae_process_commit(&sae, buf, sizeof(vec_peer_commit)) == CYW43_SAE_STATUS_UNSPECIFIED_FAILURE);

    memcpy(buf, vec_peer_commit, sizeof(vec_peer_commit));
    buf[2 + 32 + 10] ^= 1;
    check("element off curve", cyw43_sae_process_commit(&sae, buf, sizeof(vec_peer_commit)) == CYW43_SAE_STATUS_UNSPECIFIED_FAILURE);

    memcpy(buf, vec_peer_commit, sizeof(vec_peer_commit));
    mbedtls_mpi_write_binary(&sae.grp.P, buf + 2 + 32, 32);
    check("element x = p", cyw43_sae_process_commit(&sae, buf, sizeof(vec_peer_commit)) == CYW43_SAE_STATUS_UNSPECIFIED_FAILURE);

    size_t n = cyw43_sae_write_commit(&sae, buf, NULL, 0);
    check("reflected commit", cyw43_sae_process_commit(&sae, buf, n) == CYW43_SAE_STATUS_UNSPECIFIED_FAILURE);

    // The valid peer commit is still accepted after all of the above.
    check("valid commit", cyw43_sae_process_commit(&sae, vec_peer_commit, sizeof(vec_peer_commit)) == CYW43_SAE_STATUS_SUCCESS
        && memcmp(sae.pmk, vec_pmk, sizeof(vec_pmk)) == 0);

    cyw43_sae_deinit(&sae);
}

static void test_token(void) {
    printf("# anti-clogging token\n");
    uint32_t rng_state = 3;
    cyw43_sae_t sae;
    static const uint8_t token[5] = { 0xa1, 0xa2, 0xa3, 0xa4, 0xa5 };
    uint8_t buf[CYW43_SAE_COMMIT_LEN + sizeof(token)];
    cyw43_sae_init(&sae, test_rng, &rng_state);
    cyw43_sae_derive_pwe(&sae, vec_addr1, vec_addr2, (const uint8_t *)vec_password, strlen(vec_password));
    cyw43_sae_set_commit(&sae, vec_rand, vec_mask);
    size_t n = cyw43_sae_write_commit(&sae, buf, token, sizeof(token));
    check("length", n == CYW43_SAE_COMMIT_LEN + sizeof(token));
    check("layout", memcmp(buf, vec_local_commit, 2) == 0
        && memcmp(buf + 2, token, sizeof(token)) == 0
        && memcmp(buf + 2 + sizeof(token), vec_local_commit + 2, sizeof(vec_local_commit) - 2) == 0);
    cyw43_sae_deinit(&sae);

    // With hash-to-element the token goes at the end, in an Anti-Clogging Token Container element.
    uint8_t plain[CYW43_SAE_COMMIT_LEN];
    uint8_t buf2[CYW43_SAE_COMMIT_LEN + CYW43_SAE_TOKEN_CONTAINER_HDR_LEN + sizeof(token)];
    cyw43_sae_init(&sae, test_rng, &rng_state);
    derive_pwe(&sae, 1, vec_addr1, vec_addr2, vec_password);
    cyw43_sae_set_commit(&sae, vec_rand, vec_mask);
    check("h2e without token", cyw43_sae_write_commit(&sae, plain, NULL, 0) == CYW43_SAE_COMMIT_LEN);
    n = cyw43_sae_write_commit(&sae, buf2, token, sizeof(token));
    check("h2e length", n == sizeof(buf2));
    check("h2e layout", memcmp(buf2, plain, CYW43_SAE_COMMIT_LEN) == 0
        && buf2[CYW43_SAE_COMMIT_LEN] == 255 && buf2[CYW43_SAE_COMMIT_LEN + 1] == 1 + sizeof(token)
        && buf2[CYW43_SAE_COMMIT_LEN + 2] == 93
        && memcmp(buf2 + CYW43_SAE_COMMIT_LEN + 3, token, sizeof(token)) == 0);
    cyw43_sae_deinit(&sae);
}

/******************************************************************************/
// Station state machine, against a simulated AP.

int test_lock_depth;

#define MAX_SENT (16)

typedef struct _test_link_t {
    int num_sent;
    int bad_lock;
    uint32_t packet_id[MAX_SENT];
    size_t len[MAX_SENT];
    uint8_t body[MAX_SENT][CYW43_SAE_MAX_FRAME_LEN];
    int finished;
    int result;
    uint8_t pmk[CYW43_SAE_PMK_LEN];
    uint8_t pmkid[CYW43_SAE_PMKID_LEN];
    uint8_t ssid_len;
    uint8_t ssid[32];
    int timer_sets;
    uint32_t timer_ms; // 0 if not running
} test_link_t;

static const uint8_t sta_addr[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
static const uint8_t ap_addr[6] = { 0x2a, 0x9b, 0x8c, 0x7d, 0x6e, 0x5f };
static const uint8_t other_addr[6] = { 0x2a, 0x9b, 0x8c, 0x7d, 0x6e, 0x60 };
static const char ap_ssid[] = "PICO-SEC_WPA3";

static int test_send_auth(void *ctx, const uint8_t *bssid, uint32_t packet_id, const uint8_t *body, size_t len) {
    test_link_t *link = ctx;
    if (test_lock_depth != 0) {
        link->bad_lock = 1;
    }
    if (memcmp(bssid, ap_addr, 6) != 0 || link->num_sent >= MAX_SENT) {
        return -1;
    }
    link->packet_id[link->num_sent] = packet_id;
    link->len[link->num_sent] = len;
    memcpy(link->body[link->num_sent], body, len);
    link->num_sent += 1;
    return 0;
}

static void test_finish(void *ctx, int result, const uint8_t *bssid, size_t ssid_len, const uint8_t *ssid,
    const uint8_t *pmk, const uint8_t *pmkid) {
    test_link_t *link = ctx;
    (void)bssid;
    link->finished += 1;
    link->result = result;
    link->ssid_len = ssid_len;
    memcpy(link->ssid, ssid, ssid_len);
    if (pmk != NULL) {
        memcpy(link->pmk, pmk, sizeof(link->pmk));
        memcpy(link->pmkid, pmkid, sizeof(link->pmkid));
    }
}

static void test_set_timer(void *ctx, uint32_t ms) {
    test_link_t *link = ctx;
    link->timer_sets += 1;
    link->timer_ms = ms;
}

static const cyw43_sae_sta_callbacks_t test_callbacks = {
    .send_auth = test_send_auth,
    .finish = test_finish,
    .set_timer = test_set_timer,
};

static const cyw43_sae_sta_callbacks_t test_callbacks_no_timer = {
    .send_auth = test_send_auth,
    .finish = test_finish,
};

// Deliver a WLC_E_EXT_AUTH_REQ event, as the firmware does at the start of a join.
static bool ev_req(cyw43_sae_sta_t *sta, uint16_t flags) {
    uint8_t ev[60];
    memset(ev, 0xee, sizeof(ev)); // the firmware doesn't clear unused bytes
    ev[0] = flags;
    ev[1] = 0;
    memcpy(ev + 2, ap_addr, 6);
    ev[8] = strlen(ap_ssid);
    ev[9] = ev[10] = ev[11] = 0;
    memcpy(ev + 12, ap_ssid, strlen(ap_ssid));
    return cyw43_sae_sta_event(sta, CYW43_SAE_EV_EXT_AUTH_REQ, 0, ev, sizeof(ev));
}

// Deliver an authentication frame from the AP (or from src), as WLC_E_EXT_AUTH_FRAME_RX.
static bool ev_rx(cyw43_sae_sta_t *sta, const uint8_t *src, uint16_t seq, uint16_t status, const uint8_t *fields, size_t len) {
    uint8_t ev[16 + 24 + CYW43_SAE_MAX_FRAME_LEN + 8];
    memset(ev, 0, 16 + 24);
    ev[16] = 0xb0; // frame control: authentication
    memcpy(ev + 16 + 4, sta_addr, 6);
    memcpy(ev + 16 + 10, src, 6);
    memcpy(ev + 16 + 16, ap_addr, 6);
    uint8_t *body = ev + 16 + 24;
    body[0] = CYW43_SAE_AUTH_ALG;
    body[1] = 0;
    body[2] = seq;
    body[3] = 0;
    body[4] = status;
    body[5] = status >> 8;
    memcpy(body + 6, fields, len);
    return cyw43_sae_sta_event(sta, CYW43_SAE_EV_EXT_AUTH_FRAME_RX, 0, ev, 16 + 24 + 6 + len);
}

static bool ev_tx_status(cyw43_sae_sta_t *sta, uint32_t status, uint32_t packet_id) {
    uint8_t ev[4] = { packet_id, packet_id >> 8, packet_id >> 16, packet_id >> 24 };
    return cyw43_sae_sta_event(sta, CYW43_SAE_EV_MGMT_FRAME_TXSTATUS, status, ev, sizeof(ev));
}

static int is_frame_status(const test_link_t *link, int i, uint16_t seq, uint16_t status, size_t fields_len) {
    const uint8_t *b = link->body[i];
    return i < link->num_sent && link->len[i] == 6 + fields_len
           && b[0] == CYW43_SAE_AUTH_ALG && b[1] == 0 && b[2] == seq && b[3] == 0
           && b[4] == (status & 0xff) && b[5] == status >> 8;
}

static int is_frame(const test_link_t *link, int i, uint16_t seq, size_t fields_len) {
    return is_frame_status(link, i, seq, 0, fields_len);
}

// Deliver the AP's beacon (from src) with the given elements, as the firmware does with
// WLC_E_PROBRESP_MSG before asking for SAE.
static bool ev_beacon(cyw43_sae_sta_t *sta, const uint8_t *src, uint16_t fc, const uint8_t *ies, size_t ies_len) {
    uint8_t ev[16 + 24 + 12 + 64];
    memset(ev, 0, 16 + 24 + 12);
    ev[16] = fc;
    ev[17] = fc >> 8;
    memset(ev + 16 + 4, 0xff, 6);
    memcpy(ev + 16 + 10, src, 6);
    memcpy(ev + 16 + 16, src, 6);
    memcpy(ev + 16 + 24 + 12, ies, ies_len);
    return cyw43_sae_sta_event(sta, CYW43_SAE_EV_PROBRESP_MSG, 0, ev, 16 + 24 + 12 + ies_len);
}

// Beacon elements: SSID, rates, RSN (PSK and SAE), and an RSNXE with the H2E bit.
static const uint8_t ies_h2e[] = {
    0, 5, 'R', 'a', 'm', 'a', '3',
    1, 4, 0x82, 0x84, 0x8b, 0x96,
    48, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 8, 0x8c, 0,
    244, 1, 0x20,
};
// The same without the RSNXE.
static const uint8_t ies_no_h2e[] = {
    0, 5, 'R', 'a', 'm', 'a', '3',
    1, 4, 0x82, 0x84, 0x8b, 0x96,
    48, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 8, 0x8c, 0,
};
// No RSNXE, but the "SAE hash-to-element only" membership selector in the extended rates.
static const uint8_t ies_h2e_only[] = {
    0, 5, 'R', 'a', 'm', 'a', '3',
    1, 4, 0x82, 0x84, 0x8b, 0x96,
    50, 2, 0x6c, 0xfb,
};
// An RSNXE without the H2E bit, and a truncated element at the end.
static const uint8_t ies_rsnx_no_h2e[] = {
    244, 1, 0x10,
    244, 5, 0x20,
};

typedef struct _test_ap_t {
    uint32_t rng_state;
    cyw43_sae_t sae;
    uint8_t commit[CYW43_SAE_COMMIT_LEN];
    uint8_t confirm[CYW43_SAE_CONFIRM_LEN];
} test_ap_t;

// The AP takes the station's commit and makes its own commit and confirm, as a responder does.
static int ap_take_commit_pwe(test_ap_t *ap, int h2e, const char *password, const uint8_t *body, size_t len) {
    ap->rng_state = 0x31415926;
    cyw43_sae_init(&ap->sae, test_rng, &ap->rng_state);
    if (h2e) {
        cyw43_sae_derive_pwe_h2e(&ap->sae, ap_addr, sta_addr, (const uint8_t *)ap_ssid, strlen(ap_ssid),
            (const uint8_t *)password, strlen(password), NULL, 0);
    } else {
        cyw43_sae_derive_pwe(&ap->sae, ap_addr, sta_addr, (const uint8_t *)password, strlen(password));
    }
    cyw43_sae_generate_commit(&ap->sae);
    cyw43_sae_write_commit(&ap->sae, ap->commit, NULL, 0);
    int status = cyw43_sae_process_commit(&ap->sae, body + 6, len - 6);
    cyw43_sae_write_confirm(&ap->sae, ap->confirm);
    return status;
}

static int ap_take_commit(test_ap_t *ap, const char *password, const uint8_t *body, size_t len) {
    return ap_take_commit_pwe(ap, 0, password, body, len);
}

static void sta_setup(cyw43_sae_sta_t *sta, test_link_t *link, uint32_t *rng_state, const char *password) {
    memset(link, 0, sizeof(*link));
    *rng_state = 0x27182818;
    cyw43_sae_sta_init(sta, &test_callbacks, link, test_rng, rng_state);
    cyw43_sae_sta_start(sta, sta_addr, (const uint8_t *)password, strlen(password));
}

// As sta_setup, with a beacon from the AP that doesn't offer hash-to-element, so the station uses
// hunting-and-pecking.
static void sta_setup_hnp(cyw43_sae_sta_t *sta, test_link_t *link, uint32_t *rng_state, const char *password) {
    sta_setup(sta, link, rng_state, password);
    ev_beacon(sta, ap_addr, 0x0080, ies_no_h2e, sizeof(ies_no_h2e));
}

static void test_sta_exchange(const char *label, const char *ap_password, int expect) {
    printf("# station: %s\n", label);
    static cyw43_sae_sta_t sta;
    test_link_t link;
    test_ap_t ap;
    uint32_t rng_state;
    sta_setup_hnp(&sta, &link, &rng_state, "wpa3-test-key");

    check("request accepted", ev_req(&sta, 1));
    cyw43_sae_sta_process(&sta);
    check("commit sent", link.num_sent == 1 && is_frame(&link, 0, 1, CYW43_SAE_COMMIT_LEN));
    check("not finished yet", link.finished == 0);

    // The AP answers with its commit and confirm together, before the station processes either.
    check("ap accepts commit", ap_take_commit(&ap, ap_password, link.body[0], link.len[0]) == CYW43_SAE_STATUS_SUCCESS);
    check("ap commit queued", ev_rx(&sta, ap_addr, 1, 0, ap.commit, sizeof(ap.commit)));
    check("ap confirm queued", ev_rx(&sta, ap_addr, 2, 0, ap.confirm, sizeof(ap.confirm)));
    check("third frame dropped", !ev_rx(&sta, ap_addr, 2, 0, ap.confirm, sizeof(ap.confirm)));
    cyw43_sae_sta_process(&sta);
    check("confirm sent", link.num_sent >= 2 && is_frame(&link, 1, 2, CYW43_SAE_CONFIRM_LEN));
    int ap_ok = cyw43_sae_check_confirm(&ap.sae, link.body[1] + 6, link.len[1] - 6) == CYW43_SAE_STATUS_SUCCESS;
    if (expect == CYW43_SAE_RESULT_SUCCESS) {
        check("finished once", link.num_sent == 2 && link.finished == 1);
        check("result success", link.result == CYW43_SAE_RESULT_SUCCESS);
        check("ap accepts confirm", ap_ok);
        check("pmk matches ap", memcmp(link.pmk, ap.sae.pmk, CYW43_SAE_PMK_LEN) == 0);
        check("pmkid matches ap", memcmp(link.pmkid, ap.sae.pmkid, CYW43_SAE_PMKID_LEN) == 0);
        check("ssid", link.ssid_len == strlen(ap_ssid) && memcmp(link.ssid, ap_ssid, link.ssid_len) == 0);
    } else {
        check("finished once", link.num_sent == 2 && link.finished == 1);
        check("result badauth", link.result == CYW43_SAE_RESULT_BADAUTH);
        check("ap rejects confirm", !ap_ok);
    }
    check("lock released for work", !link.bad_lock && test_lock_depth == 0);

    // Late frames are ignored.
    int num_sent = link.num_sent;
    ev_rx(&sta, ap_addr, 2, 0, ap.confirm, sizeof(ap.confirm));
    cyw43_sae_sta_process(&sta);
    check("late frames ignored", link.num_sent == num_sent && link.finished == 1);

    if (expect == CYW43_SAE_RESULT_SUCCESS) {
        // A new request after success (say, a reconnect) starts a new exchange.
        check("new request accepted", ev_req(&sta, 1));
        cyw43_sae_sta_process(&sta);
        check("new commit sent", link.num_sent == 3 && is_frame(&link, 2, 1, CYW43_SAE_COMMIT_LEN)
            && memcmp(link.body[2], link.body[0], link.len[0]) != 0);
    } else {
        check("request after failure ignored", !ev_req(&sta, 1));
    }

    cyw43_sae_sta_stop(&sta);
    check("request after stop ignored", !ev_req(&sta, 1));
    cyw43_sae_deinit(&ap.sae);
}

static void test_sta_token(void) {
    printf("# station: anti-clogging token\n");
    static cyw43_sae_sta_t sta;
    test_link_t link;
    test_ap_t ap;
    uint32_t rng_state;
    sta_setup_hnp(&sta, &link, &rng_state, "wpa3-test-key");
    ev_req(&sta, 1);
    cyw43_sae_sta_process(&sta);

    static const uint8_t token_fields[2 + 32] = { 19, 0, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9 };
    ev_rx(&sta, ap_addr, 1, CYW43_SAE_STATUS_ANTI_CLOGGING_TOKEN_REQ, token_fields, sizeof(token_fields));
    cyw43_sae_sta_process(&sta);
    check("commit resent with token", link.num_sent == 2 && is_frame(&link, 1, 1, CYW43_SAE_COMMIT_LEN + 32)
        && memcmp(link.body[1] + 6, link.body[0] + 6, 2) == 0
        && memcmp(link.body[1] + 8, token_fields + 2, 32) == 0
        && memcmp(link.body[1] + 8 + 32, link.body[0] + 8, CYW43_SAE_COMMIT_LEN - 2) == 0);

    // The AP strips the token and carries on.
    uint8_t stripped[6 + CYW43_SAE_COMMIT_LEN];
    memcpy(stripped, link.body[1], 8);
    memcpy(stripped + 8, link.body[1] + 8 + 32, CYW43_SAE_COMMIT_LEN - 2);
    ap_take_commit(&ap, "wpa3-test-key", stripped, sizeof(stripped));
    ev_rx(&sta, ap_addr, 1, 0, ap.commit, sizeof(ap.commit));
    ev_rx(&sta, ap_addr, 2, 0, ap.confirm, sizeof(ap.confirm));
    cyw43_sae_sta_process(&sta);
    check("success", link.finished == 1 && link.result == CYW43_SAE_RESULT_SUCCESS
        && memcmp(link.pmk, ap.sae.pmk, CYW43_SAE_PMK_LEN) == 0);
    cyw43_sae_sta_stop(&sta);
    cyw43_sae_deinit(&ap.sae);
}

static void test_sta_failures(void) {
    printf("# station: failures\n");
    static cyw43_sae_sta_t sta;
    test_link_t link;
    uint32_t rng_state;
    uint8_t group20[2] = { 20, 0 };

    // The AP doesn't support group 19.
    sta_setup_hnp(&sta, &link, &rng_state, "wpa3-test-key");
    ev_req(&sta, 1);
    cyw43_sae_sta_process(&sta);
    ev_rx(&sta, ap_addr, 1, CYW43_SAE_STATUS_UNSUPP_FINITE_CYCLIC_GROUP, group20, sizeof(group20));
    cyw43_sae_sta_process(&sta);
    check("unsupported group fails", link.finished == 1 && link.result == CYW43_SAE_RESULT_FAIL);

    // Frames from another address are ignored, and an abort goes back to waiting.
    sta_setup_hnp(&sta, &link, &rng_state, "wpa3-test-key");
    check("frame before request ignored", !ev_rx(&sta, ap_addr, 1, 0, group20, sizeof(group20)));
    ev_req(&sta, 1);
    cyw43_sae_sta_process(&sta);
    check("frame from other address ignored", !ev_rx(&sta, other_addr, 1, 0, group20, sizeof(group20)));
    check("abort accepted", ev_req(&sta, 0));
    cyw43_sae_sta_process(&sta);
    check("no finish on abort", link.finished == 0);

    // An invalid commit from the AP.
    ev_req(&sta, 1);
    cyw43_sae_sta_process(&sta);
    uint8_t bad_commit[CYW43_SAE_COMMIT_LEN];
    memcpy(bad_commit, vec_peer_commit, sizeof(bad_commit));
    bad_commit[40] ^= 1;
    ev_rx(&sta, ap_addr, 1, 0, bad_commit, sizeof(bad_commit));
    cyw43_sae_sta_process(&sta);
    check("invalid commit fails", link.finished == 1 && link.result == CYW43_SAE_RESULT_FAIL);
    cyw43_sae_sta_stop(&sta);

    // Frames that aren't acknowledged are resent a few times.
    sta_setup_hnp(&sta, &link, &rng_state, "wpa3-test-key");
    ev_req(&sta, 1);
    cyw43_sae_sta_process(&sta);
    check("tx ok ignored", !ev_tx_status(&sta, 0, link.packet_id[0]));
    for (int i = 0; i < CYW43_SAE_MAX_RESEND + 1; ++i) {
        ev_tx_status(&sta, 1, link.packet_id[link.num_sent - 1]);
        cyw43_sae_sta_process(&sta);
    }
    check("resent 3 times", link.num_sent == 1 + CYW43_SAE_MAX_RESEND
        && memcmp(link.body[3], link.body[0], link.len[0]) == 0
        && link.packet_id[3] != link.packet_id[0]);
    ev_tx_status(&sta, 1, 12345);
    cyw43_sae_sta_process(&sta);
    check("other packet id ignored", link.num_sent == 1 + CYW43_SAE_MAX_RESEND);

    // The firmware retries the join when the AP doesn't answer, but only so often.
    for (int i = 1; i < CYW43_SAE_MAX_ATTEMPTS; ++i) {
        ev_req(&sta, 1);
        cyw43_sae_sta_process(&sta);
    }
    check("new commit per attempt", link.num_sent == 1 + CYW43_SAE_MAX_RESEND + CYW43_SAE_MAX_ATTEMPTS - 1 && link.finished == 0);
    ev_req(&sta, 1);
    cyw43_sae_sta_process(&sta);
    check("too many attempts fails", link.finished == 1 && link.result == CYW43_SAE_RESULT_FAIL);
    cyw43_sae_sta_stop(&sta);

    // When the AP never answers our confirm, the password is probably wrong.
    sta_setup_hnp(&sta, &link, &rng_state, "wpa3-test-key");
    for (int i = 0; i <= CYW43_SAE_MAX_ATTEMPTS; ++i) {
        test_ap_t ap;
        ev_req(&sta, 1);
        cyw43_sae_sta_process(&sta);
        if (i < CYW43_SAE_MAX_ATTEMPTS) {
            ap_take_commit(&ap, "wpa3-test-kez", link.body[link.num_sent - 1], link.len[link.num_sent - 1]);
            ev_rx(&sta, ap_addr, 1, 0, ap.commit, sizeof(ap.commit));
            cyw43_sae_sta_process(&sta);
            cyw43_sae_deinit(&ap.sae);
        }
    }
    check("unanswered confirms give badauth", link.finished == 1 && link.result == CYW43_SAE_RESULT_BADAUTH);
    cyw43_sae_sta_stop(&sta);

    check("password too long", cyw43_sae_sta_start(&sta, sta_addr, vec_peer_commit, CYW43_SAE_MAX_PASSWORD_LEN + 1) != 0);
    check("lock balanced", test_lock_depth == 0);
}

// Which password element method the station picks from the beacon, and a full exchange with each.
static void test_sta_h2e_choice(const char *label, const uint8_t *src, const uint8_t *ies, size_t ies_len, int expect_h2e) {
    printf("# station h2e choice: %s\n", label);
    static cyw43_sae_sta_t sta;
    test_link_t link;
    test_ap_t ap;
    uint32_t rng_state;
    sta_setup(&sta, &link, &rng_state, "wpa3-test-key");
    check("beacon needs no work", !ev_beacon(&sta, src, 0x0080, ies, ies_len));
    ev_req(&sta, 1);
    cyw43_sae_sta_process(&sta);
    uint16_t status = expect_h2e ? CYW43_SAE_STATUS_SAE_HASH_TO_ELEMENT : 0;
    check(expect_h2e ? "commit uses h2e" : "commit uses hunting-and-pecking",
        is_frame_status(&link, 0, 1, status, CYW43_SAE_COMMIT_LEN));
    check("ap accepts commit", ap_take_commit_pwe(&ap, expect_h2e, "wpa3-test-key", link.body[0], link.len[0]) == 0);
    ev_rx(&sta, ap_addr, 1, status, ap.commit, sizeof(ap.commit));
    ev_rx(&sta, ap_addr, 2, 0, ap.confirm, sizeof(ap.confirm));
    cyw43_sae_sta_process(&sta);
    check("confirm sent", is_frame(&link, 1, 2, CYW43_SAE_CONFIRM_LEN));
    check("success", link.finished == 1 && link.result == CYW43_SAE_RESULT_SUCCESS
        && memcmp(link.pmk, ap.sae.pmk, CYW43_SAE_PMK_LEN) == 0
        && cyw43_sae_check_confirm(&ap.sae, link.body[1] + 6, link.len[1] - 6) == CYW43_SAE_STATUS_SUCCESS);
    cyw43_sae_sta_stop(&sta);
    cyw43_sae_deinit(&ap.sae);
}

static void test_sta_h2e_frames(void) {
    printf("# station h2e: token and status\n");
    static cyw43_sae_sta_t sta;
    test_link_t link;
    test_ap_t ap;
    uint32_t rng_state;

    // Anti-clogging token in a container: group, then the element.
    sta_setup(&sta, &link, &rng_state, "wpa3-test-key");
    ev_beacon(&sta, ap_addr, 0x0050, ies_h2e, sizeof(ies_h2e)); // a probe response this time
    ev_req(&sta, 1);
    cyw43_sae_sta_process(&sta);
    static const uint8_t token_fields[2 + 3 + 32] = { 19, 0, 255, 33, 93, 0xa0, 0xa1, 0xa2, 0xa3 };
    ev_rx(&sta, ap_addr, 1, CYW43_SAE_STATUS_ANTI_CLOGGING_TOKEN_REQ, token_fields, sizeof(token_fields));
    cyw43_sae_sta_process(&sta);
    check("commit resent with token container", link.num_sent == 2
        && is_frame_status(&link, 1, 1, CYW43_SAE_STATUS_SAE_HASH_TO_ELEMENT, CYW43_SAE_COMMIT_LEN + 3 + 32)
        && memcmp(link.body[1] + 6, link.body[0] + 6, CYW43_SAE_COMMIT_LEN) == 0
        && memcmp(link.body[1] + 6 + CYW43_SAE_COMMIT_LEN, token_fields + 2, 3 + 32) == 0);
    // The AP ignores the elements after the commit fields.
    ap_take_commit_pwe(&ap, 1, "wpa3-test-key", link.body[1], link.len[1]);
    ev_rx(&sta, ap_addr, 1, CYW43_SAE_STATUS_SAE_HASH_TO_ELEMENT, ap.commit, sizeof(ap.commit));
    ev_rx(&sta, ap_addr, 2, 0, ap.confirm, sizeof(ap.confirm));
    cyw43_sae_sta_process(&sta);
    check("success after token", link.finished == 1 && link.result == CYW43_SAE_RESULT_SUCCESS
        && memcmp(link.pmk, ap.sae.pmk, CYW43_SAE_PMK_LEN) == 0);
    cyw43_sae_sta_stop(&sta);
    cyw43_sae_deinit(&ap.sae);

    // A raw token (no container) is refused when using H2E.
    sta_setup(&sta, &link, &rng_state, "wpa3-test-key");
    ev_beacon(&sta, ap_addr, 0x0080, ies_h2e, sizeof(ies_h2e));
    ev_req(&sta, 1);
    cyw43_sae_sta_process(&sta);
    static const uint8_t raw_token[2 + 8] = { 19, 0, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7 };
    ev_rx(&sta, ap_addr, 1, CYW43_SAE_STATUS_ANTI_CLOGGING_TOKEN_REQ, raw_token, sizeof(raw_token));
    cyw43_sae_sta_process(&sta);
    check("raw token refused", link.num_sent == 1 && link.finished == 1 && link.result == CYW43_SAE_RESULT_FAIL);
    cyw43_sae_sta_stop(&sta);

    // So is a container whose length runs past the frame.
    sta_setup(&sta, &link, &rng_state, "wpa3-test-key");
    ev_beacon(&sta, ap_addr, 0x0080, ies_h2e, sizeof(ies_h2e));
    ev_req(&sta, 1);
    cyw43_sae_sta_process(&sta);
    static const uint8_t long_container[2 + 3 + 4] = { 19, 0, 255, 9, 93, 1, 2, 3, 4 };
    ev_rx(&sta, ap_addr, 1, CYW43_SAE_STATUS_ANTI_CLOGGING_TOKEN_REQ, long_container, sizeof(long_container));
    cyw43_sae_sta_process(&sta);
    check("overlong container refused", link.num_sent == 1 && link.finished == 1 && link.result == CYW43_SAE_RESULT_FAIL);
    cyw43_sae_sta_stop(&sta);

    // An AP commit with the wrong status for the method isn't used.  With H2E, the station tries
    // hunting-and-pecking instead (see test_sta_h2e_first); without, it gives up.
    sta_setup(&sta, &link, &rng_state, "wpa3-test-key");
    ev_beacon(&sta, ap_addr, 0x0080, ies_h2e, sizeof(ies_h2e));
    ev_req(&sta, 1);
    cyw43_sae_sta_process(&sta);
    ap_take_commit_pwe(&ap, 1, "wpa3-test-key", link.body[0], link.len[0]);
    ev_rx(&sta, ap_addr, 1, 0, ap.commit, sizeof(ap.commit));
    cyw43_sae_sta_process(&sta);
    check("status 0 commit with h2e: h&p next", link.num_sent == 2 && link.finished == 0
        && is_frame(&link, 1, 1, CYW43_SAE_COMMIT_LEN));
    cyw43_sae_sta_stop(&sta);
    cyw43_sae_deinit(&ap.sae);

    sta_setup_hnp(&sta, &link, &rng_state, "wpa3-test-key");
    ev_req(&sta, 1);
    cyw43_sae_sta_process(&sta);
    ap_take_commit(&ap, "wpa3-test-key", link.body[0], link.len[0]);
    ev_rx(&sta, ap_addr, 1, CYW43_SAE_STATUS_SAE_HASH_TO_ELEMENT, ap.commit, sizeof(ap.commit));
    cyw43_sae_sta_process(&sta);
    check("status 126 commit refused without h2e", link.num_sent == 1 && link.finished == 1 && link.result == CYW43_SAE_RESULT_FAIL);
    cyw43_sae_sta_stop(&sta);
    cyw43_sae_deinit(&ap.sae);

    // A beacon that isn't a beacon or probe response, or is too short, changes nothing.
    sta_setup(&sta, &link, &rng_state, "wpa3-test-key");
    ev_beacon(&sta, ap_addr, 0x00b0, ies_no_h2e, sizeof(ies_no_h2e));
    cyw43_sae_sta_event(&sta, CYW43_SAE_EV_PROBRESP_MSG, 0, ies_no_h2e, 20);
    ev_req(&sta, 1);
    cyw43_sae_sta_process(&sta);
    check("other frames ignored", is_frame_status(&link, 0, 1, CYW43_SAE_STATUS_SAE_HASH_TO_ELEMENT, CYW43_SAE_COMMIT_LEN));
    cyw43_sae_sta_stop(&sta);

    // The latest beacon counts: a later one without H2E, from the same AP, turns it off.
    sta_setup(&sta, &link, &rng_state, "wpa3-test-key");
    ev_beacon(&sta, ap_addr, 0x0080, ies_h2e, sizeof(ies_h2e));
    ev_beacon(&sta, ap_addr, 0x0080, ies_no_h2e, sizeof(ies_no_h2e));
    ev_req(&sta, 1);
    cyw43_sae_sta_process(&sta);
    check("latest beacon counts", is_frame(&link, 0, 1, CYW43_SAE_COMMIT_LEN));
    cyw43_sae_sta_stop(&sta);
    check("lock balanced", test_lock_depth == 0);
}

// Run one exchange from a request, with an AP using the given method, and return whether it worked.
static int sta_run_exchange(cyw43_sae_sta_t *sta, test_link_t *link, int ap_h2e, int *used_h2e) {
    test_ap_t ap;
    int first = link->num_sent;
    int finished = link->finished;
    ev_req(sta, 1);
    cyw43_sae_sta_process(sta);
    *used_h2e = is_frame_status(link, first, 1, CYW43_SAE_STATUS_SAE_HASH_TO_ELEMENT, CYW43_SAE_COMMIT_LEN);
    ap_take_commit_pwe(&ap, ap_h2e, "wpa3-test-key", link->body[first], link->len[first]);
    uint16_t status = ap_h2e ? CYW43_SAE_STATUS_SAE_HASH_TO_ELEMENT : 0;
    ev_rx(sta, ap_addr, 1, status, ap.commit, sizeof(ap.commit));
    ev_rx(sta, ap_addr, 2, 0, ap.confirm, sizeof(ap.confirm));
    cyw43_sae_sta_process(sta);
    cyw43_sae_deinit(&ap.sae);
    return link->finished == finished + 1 && link->result == CYW43_SAE_RESULT_SUCCESS;
}

static void test_sta_h2e_fallback(void) {
    printf("# station h2e: fallback after a refused association\n");
    static cyw43_sae_sta_t sta;
    test_link_t link;
    uint32_t rng_state;
    int h2e;

    // The beacon says the AP doesn't do hash-to-element, but it refuses the association after
    // hunting-and-pecking.
    sta_setup_hnp(&sta, &link, &rng_state, "wpa3-test-key");
    check("h&p from the beacon", sta_run_exchange(&sta, &link, 0, &h2e) && !h2e);
    check("other status: no retry", !cyw43_sae_sta_assoc_failed(&sta, ap_addr, 30));
    check("other ap: no retry", !cyw43_sae_sta_assoc_failed(&sta, other_addr, 1));
    check("unspecified failure: retry", cyw43_sae_sta_assoc_failed(&sta, ap_addr, 1));
    check("only once", !cyw43_sae_sta_assoc_failed(&sta, ap_addr, 1));

    // The firmware asks again, and this time it's hash-to-element, whatever the beacon says.
    ev_beacon(&sta, ap_addr, 0x0080, ies_no_h2e, sizeof(ies_no_h2e));
    check("retry uses h2e", sta_run_exchange(&sta, &link, 1, &h2e) && h2e);
    check("no retry after h2e", !cyw43_sae_sta_assoc_failed(&sta, ap_addr, 1));

    // A new join goes by the beacon again.
    link.num_sent = 0; // the link only holds a few frames
    cyw43_sae_sta_start(&sta, sta_addr, (const uint8_t *)"wpa3-test-key", 13);
    check("next join goes by the beacon", sta_run_exchange(&sta, &link, 0, &h2e) && !h2e);

    // Not after a failed exchange.
    link.num_sent = 0; // the link only holds a few frames
    cyw43_sae_sta_start(&sta, sta_addr, (const uint8_t *)"wpa3-test-key", 13);
    ev_req(&sta, 1);
    cyw43_sae_sta_process(&sta);
    uint8_t group[2] = { 19, 0 };
    ev_rx(&sta, ap_addr, 1, CYW43_SAE_STATUS_UNSPECIFIED_FAILURE, group, sizeof(group));
    cyw43_sae_sta_process(&sta);
    check("no retry after failed exchange", link.result == CYW43_SAE_RESULT_FAIL && !cyw43_sae_sta_assoc_failed(&sta, ap_addr, 1));
    cyw43_sae_sta_stop(&sta);
    check("lock balanced", test_lock_depth == 0);
}

// Hash-to-element first, against an AP that only does hunting-and-pecking.  hostapd with
// sae_pwe=0 answers an H2E commit from a new station with status 1 and no body.
static void test_sta_h2e_first(void) {
    printf("# station h2e first\n");
    static cyw43_sae_sta_t sta;
    test_link_t link;
    uint32_t rng_state;
    int h2e;
    static const uint8_t group[2] = { 19, 0 }; // only for its address: frames with no fields

    // A beacon still decides, when there is one.
    sta_setup(&sta, &link, &rng_state, "wpa3-test-key");
    ev_beacon(&sta, ap_addr, 0x0080, ies_rsnx_no_h2e, sizeof(ies_rsnx_no_h2e));
    check("beacon without h2e: h&p", sta_run_exchange(&sta, &link, 0, &h2e) && !h2e);
    sta_setup(&sta, &link, &rng_state, "wpa3-test-key");
    ev_beacon(&sta, ap_addr, 0x0080, ies_h2e_only, sizeof(ies_h2e_only));
    check("h2e-only beacon: h2e", sta_run_exchange(&sta, &link, 1, &h2e) && h2e);

    // No beacon: H2E first, which works with an H2E AP.
    sta_setup(&sta, &link, &rng_state, "wpa3-test-key");
    check("no beacon: h2e", sta_run_exchange(&sta, &link, 1, &h2e) && h2e);

    // An H&P-only AP refuses it, and the station goes straight on with H&P.
    link.num_sent = 0; // the link only holds a few frames
    link.finished = 0;
    cyw43_sae_sta_start(&sta, sta_addr, (const uint8_t *)"wpa3-test-key", 13);
    ev_req(&sta, 1);
    cyw43_sae_sta_process(&sta);
    check("h2e commit", is_frame_status(&link, 0, 1, CYW43_SAE_STATUS_SAE_HASH_TO_ELEMENT, CYW43_SAE_COMMIT_LEN));
    ev_rx(&sta, ap_addr, 1, CYW43_SAE_STATUS_UNSPECIFIED_FAILURE, group, 0);
    cyw43_sae_sta_process(&sta);
    check("refused: h&p commit, not finished", link.num_sent == 2 && link.finished == 0
        && is_frame_status(&link, 1, 1, 0, CYW43_SAE_COMMIT_LEN));
    test_ap_t ap;
    ap_take_commit_pwe(&ap, 0, "wpa3-test-key", link.body[1], link.len[1]);
    ev_rx(&sta, ap_addr, 1, 0, ap.commit, sizeof(ap.commit));
    ev_rx(&sta, ap_addr, 2, 0, ap.confirm, sizeof(ap.confirm));
    cyw43_sae_sta_process(&sta);
    check("h&p works", link.finished == 1 && link.result == CYW43_SAE_RESULT_SUCCESS
        && memcmp(link.pmk, ap.sae.pmk, CYW43_SAE_PMK_LEN) == 0);
    cyw43_sae_deinit(&ap.sae);

    // The next join to this SSID starts with H&P.
    link.num_sent = 0; // the link only holds a few frames
    cyw43_sae_sta_start(&sta, sta_addr, (const uint8_t *)"wpa3-test-key", 13);
    check("next join: h&p", sta_run_exchange(&sta, &link, 0, &h2e) && !h2e);

    // Unless a beacon from the AP says it does H2E.
    link.num_sent = 0; // the link only holds a few frames
    cyw43_sae_sta_start(&sta, sta_addr, (const uint8_t *)"wpa3-test-key", 13);
    ev_beacon(&sta, ap_addr, 0x0080, ies_h2e, sizeof(ies_h2e));
    check("beacon overrides ssid", sta_run_exchange(&sta, &link, 1, &h2e) && h2e);

    // An association refused after H&P turns H2E back on for the SSID.  (A beacon from another AP
    // makes the station forget the one above.)
    link.num_sent = 0; // the link only holds a few frames
    cyw43_sae_sta_start(&sta, sta_addr, (const uint8_t *)"wpa3-test-key", 13);
    ev_beacon(&sta, other_addr, 0x0080, ies_no_h2e, sizeof(ies_no_h2e));
    check("h&p again", sta_run_exchange(&sta, &link, 0, &h2e) && !h2e);
    check("assoc refused: retry", cyw43_sae_sta_assoc_failed(&sta, ap_addr, 1));
    check("retry uses h2e", sta_run_exchange(&sta, &link, 1, &h2e) && h2e);
    link.num_sent = 0; // the link only holds a few frames
    cyw43_sae_sta_start(&sta, sta_addr, (const uint8_t *)"wpa3-test-key", 13);
    check("then h2e first again", sta_run_exchange(&sta, &link, 1, &h2e) && h2e);

    // Only one go with H&P per request: a refusal of that fails.
    link.num_sent = 0; // the link only holds a few frames
    link.finished = 0;
    cyw43_sae_sta_start(&sta, sta_addr, (const uint8_t *)"wpa3-test-key", 13);
    ev_req(&sta, 1);
    cyw43_sae_sta_process(&sta);
    ev_rx(&sta, ap_addr, 1, CYW43_SAE_STATUS_UNSPECIFIED_FAILURE, group, 0);
    cyw43_sae_sta_process(&sta);
    ev_rx(&sta, ap_addr, 1, CYW43_SAE_STATUS_UNSPECIFIED_FAILURE, group, 0);
    cyw43_sae_sta_process(&sta);
    check("second refusal fails", link.num_sent == 2 && link.finished == 1 && link.result == CYW43_SAE_RESULT_FAIL);

    // An AP that ignores the status and answers with an H&P commit gets an H&P exchange.
    sta_setup(&sta, &link, &rng_state, "wpa3-test-key");
    ev_req(&sta, 1);
    cyw43_sae_sta_process(&sta);
    ap_take_commit_pwe(&ap, 0, "wpa3-test-key", link.body[0], link.len[0]);
    ev_rx(&sta, ap_addr, 1, 0, ap.commit, sizeof(ap.commit));
    cyw43_sae_sta_process(&sta);
    check("h&p commit answer: h&p commit", link.num_sent == 2 && link.finished == 0
        && is_frame_status(&link, 1, 1, 0, CYW43_SAE_COMMIT_LEN));
    // The AP resends its commit for the new one, with a confirm.
    cyw43_sae_process_commit(&ap.sae, link.body[1] + 6, link.len[1] - 6);
    cyw43_sae_write_confirm(&ap.sae, ap.confirm);
    ev_rx(&sta, ap_addr, 1, 0, ap.commit, sizeof(ap.commit));
    ev_rx(&sta, ap_addr, 2, 0, ap.confirm, sizeof(ap.confirm));
    cyw43_sae_sta_process(&sta);
    check("then works", link.finished == 1 && link.result == CYW43_SAE_RESULT_SUCCESS
        && memcmp(link.pmk, ap.sae.pmk, CYW43_SAE_PMK_LEN) == 0);
    cyw43_sae_deinit(&ap.sae);

    // A wrong password with H2E is bad auth, without trying H&P.
    sta_setup(&sta, &link, &rng_state, "wpa3-test-kez");
    ev_req(&sta, 1);
    cyw43_sae_sta_process(&sta);
    ap_take_commit_pwe(&ap, 1, "wpa3-test-key", link.body[0], link.len[0]);
    ev_rx(&sta, ap_addr, 1, CYW43_SAE_STATUS_SAE_HASH_TO_ELEMENT, ap.commit, sizeof(ap.commit));
    cyw43_sae_sta_process(&sta);
    ev_rx(&sta, ap_addr, 2, 15, group, 0);
    cyw43_sae_sta_process(&sta);
    check("wrong password: badauth", link.num_sent == 2 && link.finished == 1 && link.result == CYW43_SAE_RESULT_BADAUTH);
    cyw43_sae_deinit(&ap.sae);
    cyw43_sae_sta_stop(&sta);
    check("lock balanced", test_lock_depth == 0);
}

// Resending, when the AP doesn't answer.
static void test_sta_timer(void) {
    printf("# station: resends\n");
    static cyw43_sae_sta_t sta;
    test_link_t link;
    test_ap_t ap;
    uint32_t rng_state;
    int h2e;

    // An H2E commit that's never answered is resent, then H&P is tried the same way, then it fails.
    sta_setup(&sta, &link, &rng_state, "wpa3-test-key");
    ev_req(&sta, 1);
    cyw43_sae_sta_process(&sta);
    check("timer set with commit", link.timer_ms == CYW43_SAE_RETRANS_MS);
    for (int i = 0; i < CYW43_SAE_MAX_RETRANS; ++i) {
        cyw43_sae_sta_timeout(&sta);
    }
    int ok = link.num_sent == 1 + CYW43_SAE_MAX_RETRANS;
    for (int i = 1; ok && i < link.num_sent; ++i) {
        ok = link.len[i] == link.len[0] && memcmp(link.body[i], link.body[0], link.len[0]) == 0
            && link.packet_id[i] != link.packet_id[i - 1];
    }
    check("h2e commit resent", ok && link.finished == 0 && link.timer_ms == CYW43_SAE_RETRANS_MS);
    cyw43_sae_sta_timeout(&sta);
    int n = link.num_sent;
    check("then h&p", n == 2 + CYW43_SAE_MAX_RETRANS && is_frame(&link, n - 1, 1, CYW43_SAE_COMMIT_LEN)
        && link.finished == 0 && link.timer_ms == CYW43_SAE_RETRANS_MS);
    for (int i = 0; i < CYW43_SAE_MAX_RETRANS; ++i) {
        cyw43_sae_sta_timeout(&sta);
    }
    check("h&p commit resent", link.num_sent == n + CYW43_SAE_MAX_RETRANS
        && memcmp(link.body[link.num_sent - 1], link.body[n - 1], link.len[n - 1]) == 0);
    cyw43_sae_sta_timeout(&sta);
    check("then fails", link.finished == 1 && link.result == CYW43_SAE_RESULT_FAIL && link.timer_ms == 0);
    n = link.num_sent;
    cyw43_sae_sta_timeout(&sta);
    check("timeout after finish ignored", link.num_sent == n && link.finished == 1);
    cyw43_sae_sta_stop(&sta);

    // An H&P commit isn't followed by anything else.
    sta_setup_hnp(&sta, &link, &rng_state, "wpa3-test-key");
    ev_req(&sta, 1);
    cyw43_sae_sta_process(&sta);
    for (int i = 0; i <= CYW43_SAE_MAX_RETRANS; ++i) {
        cyw43_sae_sta_timeout(&sta);
    }
    check("h&p only: fails", link.num_sent == 1 + CYW43_SAE_MAX_RETRANS && link.finished == 1
        && link.result == CYW43_SAE_RESULT_FAIL);
    cyw43_sae_sta_stop(&sta);

    // An unanswered confirm is resent, then gives bad auth.
    sta_setup(&sta, &link, &rng_state, "wpa3-test-key");
    ev_req(&sta, 1);
    cyw43_sae_sta_process(&sta);
    ap_take_commit_pwe(&ap, 1, "wpa3-test-key", link.body[0], link.len[0]);
    ev_rx(&sta, ap_addr, 1, CYW43_SAE_STATUS_SAE_HASH_TO_ELEMENT, ap.commit, sizeof(ap.commit));
    cyw43_sae_sta_process(&sta);
    check("timer set with confirm", is_frame(&link, 1, 2, CYW43_SAE_CONFIRM_LEN) && link.timer_ms == CYW43_SAE_RETRANS_MS);
    for (int i = 0; i < CYW43_SAE_MAX_RETRANS; ++i) {
        cyw43_sae_sta_timeout(&sta);
    }
    check("confirm resent", link.num_sent == 2 + CYW43_SAE_MAX_RETRANS
        && memcmp(link.body[link.num_sent - 1], link.body[1], link.len[1]) == 0);
    cyw43_sae_sta_timeout(&sta);
    check("then badauth", link.finished == 1 && link.result == CYW43_SAE_RESULT_BADAUTH && link.timer_ms == 0);
    cyw43_sae_sta_stop(&sta);
    cyw43_sae_deinit(&ap.sae);

    // A late answer, after a resend, still works.  Old confirms from an earlier exchange, as the
    // CYW43439 AP sends for a few seconds after a failed one, are ignored meanwhile.
    sta_setup(&sta, &link, &rng_state, "wpa3-test-key");
    ev_req(&sta, 1);
    cyw43_sae_sta_process(&sta);
    static const uint8_t old_confirm[CYW43_SAE_CONFIRM_LEN] = { 3, 0, 0xc5, 0xa2 };
    ev_rx(&sta, ap_addr, 2, 0, old_confirm, sizeof(old_confirm));
    cyw43_sae_sta_process(&sta);
    check("old confirm ignored", link.num_sent == 1 && link.finished == 0);
    cyw43_sae_sta_timeout(&sta);
    check("commit resent once", link.num_sent == 2 && memcmp(link.body[1], link.body[0], link.len[0]) == 0);
    ap_take_commit_pwe(&ap, 1, "wpa3-test-key", link.body[1], link.len[1]);
    ev_rx(&sta, ap_addr, 1, CYW43_SAE_STATUS_SAE_HASH_TO_ELEMENT, ap.commit, sizeof(ap.commit));
    ev_rx(&sta, ap_addr, 2, 0, ap.confirm, sizeof(ap.confirm));
    cyw43_sae_sta_process(&sta);
    check("late answer works", link.finished == 1 && link.result == CYW43_SAE_RESULT_SUCCESS
        && memcmp(link.pmk, ap.sae.pmk, CYW43_SAE_PMK_LEN) == 0);
    check("timer stopped", link.timer_ms == 0);
    cyw43_sae_deinit(&ap.sae);
    cyw43_sae_sta_stop(&sta);

    // An AP that only sends frames of an earlier exchange does hash-to-element, so the station
    // doesn't try hunting-and-pecking.
    sta_setup(&sta, &link, &rng_state, "wpa3-test-key");
    ev_req(&sta, 1);
    cyw43_sae_sta_process(&sta);
    for (int i = 0; i <= CYW43_SAE_MAX_RETRANS; ++i) {
        ev_rx(&sta, ap_addr, 2, 0, old_confirm, sizeof(old_confirm));
        cyw43_sae_sta_process(&sta);
        cyw43_sae_sta_timeout(&sta);
    }
    check("busy ap: no h&p, fails", link.num_sent == 1 + CYW43_SAE_MAX_RETRANS && link.finished == 1
        && link.result == CYW43_SAE_RESULT_FAIL);
    cyw43_sae_sta_stop(&sta);

    // The set_timer callback is optional.
    memset(&link, 0, sizeof(link));
    rng_state = 0x27182818;
    cyw43_sae_sta_init(&sta, &test_callbacks_no_timer, &link, test_rng, &rng_state);
    cyw43_sae_sta_start(&sta, sta_addr, (const uint8_t *)"wpa3-test-key", 13);
    check("no timer callback", sta_run_exchange(&sta, &link, 1, &h2e) && h2e && link.timer_sets == 0);
    cyw43_sae_sta_stop(&sta);
    check("lock balanced", test_lock_depth == 0);
}

int main(void) {
    test_vectors();
    test_h2e_vectors();
    test_exchange("same password", 0, 0, "wpa3-test-key", "wpa3-test-key", 1);
    test_exchange("different password", 0, 0, "wpa3-test-key", "wpa3-test-kez", 0);
    test_exchange("h2e, same password", 1, 1, "wpa3-test-key", "wpa3-test-key", 1);
    test_exchange("h2e, different password", 1, 1, "wpa3-test-key", "wpa3-test-kez", 0);
    test_exchange("h2e against hunting-and-pecking", 1, 0, "wpa3-test-key", "wpa3-test-key", 0);
    test_bad_commits();
    test_token();
    test_sta_exchange("same password", "wpa3-test-key", CYW43_SAE_RESULT_SUCCESS);
    test_sta_exchange("wrong password", "wpa3-test-kez", CYW43_SAE_RESULT_BADAUTH);
    test_sta_token();
    test_sta_failures();
    test_sta_h2e_choice("rsnxe with h2e", ap_addr, ies_h2e, sizeof(ies_h2e), 1);
    test_sta_h2e_choice("no rsnxe", ap_addr, ies_no_h2e, sizeof(ies_no_h2e), 0);
    test_sta_h2e_choice("h2e-only selector", ap_addr, ies_h2e_only, sizeof(ies_h2e_only), 1);
    test_sta_h2e_choice("rsnxe without h2e", ap_addr, ies_rsnx_no_h2e, sizeof(ies_rsnx_no_h2e), 0);
    test_sta_h2e_choice("beacon from another ap", other_addr, ies_no_h2e, sizeof(ies_no_h2e), 1);
    test_sta_h2e_frames();
    test_sta_h2e_fallback();
    test_sta_h2e_first();
    test_sta_timer();
    return 0;
}
