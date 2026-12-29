/*
 * This file is part of the cyw43-driver
 *
 * Copyright (C) 2019-2026 George Robotics Pty Ltd
 *
 * SPDX-License-Identifier: MIT
 */

// SAE for a WPA3 station, following IEEE Std 802.11-2020 12.4, for group 19 (NIST P-256), with the
// password element derived by hunting-and-pecking or hash-to-element.

#include <string.h>

#include "cyw43_config.h"

#if CYW43_ENABLE_SAE_HOST

#include "mbedtls/constant_time.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"

#include "cyw43_sae.h"

// Minimum number of hunting-and-pecking iterations, to hide how many were needed (12.4.4.2.2).
#define SAE_PWE_MIN_ITER (40)

// Give up on the password element after this many iterations (should never happen).
#define SAE_PWE_MAX_ITER (200)

// Length of an uncompressed point: 0x04, x, y.
#define SAE_POINT_BIN_LEN (1 + 2 * CYW43_SAE_PRIME_LEN)

// Length of the hash-to-element pwd-value: olen(p) + ceil(olen(p) / 2).
#define SAE_H2E_PWD_VALUE_LEN (CYW43_SAE_PRIME_LEN + (CYW43_SAE_PRIME_LEN + 1) / 2)

// The Z parameter of the simplified SWU method for P-256 (12.4.4.2.3, Table 12-1).
#define SAE_SSWU_Z (-10)

// Element ID and extension for the Anti-Clogging Token Container element.
#define SAE_EID_EXTENSION (255)
#define SAE_EID_EXT_ANTI_CLOGGING_TOKEN (93)

/******************************************************************************/
// Helper functions

#define SAE_ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))

// Constant-time copy: out = mask ? a : b, where mask is 0x00 or 0xff.
static void sae_ct_select(uint8_t mask, const uint8_t *a, const uint8_t *b, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        out[i] = (a[i] & mask) | (b[i] & ~mask);
    }
}

// Constant-time comparison of two big-endian numbers.  Returns 1 if a < b, otherwise 0.
static unsigned int sae_ct_lt(const uint8_t *a, const uint8_t *b, size_t n) {
    unsigned int done = 0;
    unsigned int less = 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned int lt = ((unsigned int)a[i] - (unsigned int)b[i]) >> (sizeof(unsigned int) * 8 - 1);
        unsigned int diff = a[i] ^ b[i];
        unsigned int ne = (diff | (0u - diff)) >> (sizeof(unsigned int) * 8 - 1);
        less |= lt & (done ^ 1);
        done |= ne;
    }
    return less;
}

// HMAC-SHA256 of the concatenation of n buffers.
static int sae_hmac_sha256(const uint8_t *key, size_t key_len, size_t n,
    const uint8_t *const *data, const size_t *len, uint8_t *out) {
    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    int ret = mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
    if (ret == 0) {
        ret = mbedtls_md_hmac_starts(&ctx, key, key_len);
    }
    for (size_t i = 0; ret == 0 && i < n; ++i) {
        ret = mbedtls_md_hmac_update(&ctx, data[i], len[i]);
    }
    if (ret == 0) {
        ret = mbedtls_md_hmac_finish(&ctx, out);
    }
    mbedtls_md_free(&ctx);
    return ret;
}

// KDF-Hash-Length with SHA256 (12.7.1.6.2): the concatenation of
// HMAC-SHA256(key, i || label || context || length) for i = 1, 2, ..., with i and the length in bits
// as 16-bit little-endian values.  The output is a whole number of bytes.
static int sae_kdf_sha256(const uint8_t *key, const char *label,
    const uint8_t *context, size_t context_len, uint8_t *out, size_t out_len) {
    uint8_t counter_le[2];
    uint8_t length_le[2] = { (out_len * 8) & 0xff, (out_len * 8) >> 8 };
    const uint8_t *data[4] = { counter_le, (const uint8_t *)label, context, length_le };
    size_t len[4] = { 2, strlen(label), context_len, 2 };
    uint8_t hash[32];
    for (uint16_t counter = 1; out_len > 0; ++counter) {
        counter_le[0] = counter & 0xff;
        counter_le[1] = counter >> 8;
        int ret = sae_hmac_sha256(key, 32, 4, data, len, hash);
        if (ret != 0) {
            return ret;
        }
        size_t n = out_len < sizeof(hash) ? out_len : sizeof(hash);
        memcpy(out, hash, n);
        out += n;
        out_len -= n;
    }
    mbedtls_platform_zeroize(hash, sizeof(hash));
    return 0;
}

// HKDF-Expand with SHA256 (RFC 5869): T(i) = HMAC-SHA256(prk, T(i - 1) || info || i), with T(0)
// empty, concatenated.
static int sae_hkdf_expand_sha256(const uint8_t *prk, const char *info, uint8_t *out, size_t out_len) {
    uint8_t t[32];
    size_t t_len = 0;
    int ret = 0;
    for (uint8_t i = 1; out_len > 0; ++i) {
        const uint8_t *data[3] = { t, (const uint8_t *)info, &i };
        size_t len[3] = { t_len, strlen(info), 1 };
        ret = sae_hmac_sha256(prk, 32, 3, data, len, t);
        if (ret != 0) {
            break;
        }
        size_t n = out_len < sizeof(t) ? out_len : sizeof(t);
        memcpy(out, t, n);
        out += n;
        out_len -= n;
        t_len = sizeof(t);
    }
    mbedtls_platform_zeroize(t, sizeof(t));
    return ret;
}

// Write MAX(addr1, addr2) || MIN(addr1, addr2) to addrs.
static void sae_max_min_addr(const uint8_t *addr1, const uint8_t *addr2, uint8_t *addrs) {
    if (memcmp(addr1, addr2, 6) > 0) {
        memcpy(addrs, addr1, 6);
        memcpy(addrs + 6, addr2, 6);
    } else {
        memcpy(addrs, addr2, 6);
        memcpy(addrs + 6, addr1, 6);
    }
}

// y_sqr = x^3 + a.x + b mod p, where a = -3 for P-256.
static int sae_compute_y_sqr(cyw43_sae_t *sae, const mbedtls_mpi *x, mbedtls_mpi *y_sqr) {
    int ret;
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(y_sqr, x, x));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(y_sqr, y_sqr, &sae->grp.P));
    MBEDTLS_MPI_CHK(mbedtls_mpi_sub_int(y_sqr, y_sqr, 3));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(y_sqr, y_sqr, x));
    MBEDTLS_MPI_CHK(mbedtls_mpi_add_mpi(y_sqr, y_sqr, &sae->grp.B));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(y_sqr, y_sqr, &sae->grp.P));
cleanup:
    return ret;
}

// Compute the Legendre symbol of val modulo p, as val^((p - 1) / 2).  Sets *is_one if it's 1 and
// *is_minus_one if it's -1.
static int sae_legendre(cyw43_sae_t *sae, const mbedtls_mpi *val, const mbedtls_mpi *exp,
    unsigned int *is_one, unsigned int *is_minus_one) {
    int ret;
    mbedtls_mpi lgr;
    mbedtls_mpi_init(&lgr);
    MBEDTLS_MPI_CHK(mbedtls_mpi_exp_mod(&lgr, val, exp, &sae->grp.P, NULL));
    *is_one = mbedtls_mpi_cmp_int(&lgr, 1) == 0;
    MBEDTLS_MPI_CHK(mbedtls_mpi_add_int(&lgr, &lgr, 1));
    *is_minus_one = mbedtls_mpi_cmp_mpi(&lgr, &sae->grp.P) == 0;
cleanup:
    mbedtls_mpi_free(&lgr);
    return ret;
}

// Determine whether val is a quadratic residue modulo p, blinding val so the time taken doesn't
// depend on it (as hostapd's dragonfly_is_quadratic_residue_blind).  Sets *res to 1 if it is a
// quadratic residue, otherwise 0.
static int sae_is_qr_blind(cyw43_sae_t *sae, const mbedtls_mpi *val, const uint8_t *qr_bin,
    const uint8_t *qnr_bin, const mbedtls_mpi *exp, unsigned int *res) {
    int ret;
    mbedtls_mpi r, num, q;
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&num);
    mbedtls_mpi_init(&q);
    uint8_t q_bin[CYW43_SAE_PRIME_LEN];

    // num = val * r * r mod p, for a random r in [1, p - 1].
    MBEDTLS_MPI_CHK(mbedtls_mpi_random(&r, 1, &sae->grp.P, sae->f_rng, sae->p_rng));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&num, val, &r));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&num, &num, &sae->grp.P));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&num, &num, &r));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&num, &num, &sae->grp.P));

    // If r is odd then num *= qr and val is a residue if the Legendre symbol is 1.  Otherwise
    // num *= qnr and val is a residue if the symbol is -1.
    unsigned int odd = mbedtls_mpi_get_bit(&r, 0);
    sae_ct_select((uint8_t)(0u - odd), qr_bin, qnr_bin, q_bin, CYW43_SAE_PRIME_LEN);
    MBEDTLS_MPI_CHK(mbedtls_mpi_read_binary(&q, q_bin, CYW43_SAE_PRIME_LEN));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&num, &num, &q));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&num, &num, &sae->grp.P));

    unsigned int is_one, is_minus_one;
    MBEDTLS_MPI_CHK(sae_legendre(sae, &num, exp, &is_one, &is_minus_one));
    *res = (is_one & odd) | (is_minus_one & (odd ^ 1));

cleanup:
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&num);
    mbedtls_mpi_free(&q);
    return ret;
}

// Write a scalar and an element as big-endian bytes: scalar, x, y.
static int sae_write_scalar_element(cyw43_sae_t *sae, const mbedtls_mpi *scalar,
    const mbedtls_ecp_point *element, uint8_t *buf) {
    uint8_t point_bin[SAE_POINT_BIN_LEN];
    size_t olen;
    int ret = mbedtls_mpi_write_binary(scalar, buf, CYW43_SAE_PRIME_LEN);
    if (ret == 0) {
        ret = mbedtls_ecp_point_write_binary(&sae->grp, element, MBEDTLS_ECP_PF_UNCOMPRESSED,
            &olen, point_bin, sizeof(point_bin));
    }
    if (ret == 0) {
        memcpy(buf + CYW43_SAE_PRIME_LEN, point_bin + 1, 2 * CYW43_SAE_PRIME_LEN);
    }
    return ret;
}

// Compute the confirm value: HMAC-SHA256(KCK, send_confirm || scalar1 || element1 || scalar2 ||
// element2), with send_confirm as a 16-bit little-endian value.
static int sae_compute_confirm(cyw43_sae_t *sae, const uint8_t *send_confirm_le,
    const mbedtls_mpi *scalar1, const mbedtls_ecp_point *element1,
    const mbedtls_mpi *scalar2, const mbedtls_ecp_point *element2, uint8_t *out) {
    uint8_t se1[3 * CYW43_SAE_PRIME_LEN];
    uint8_t se2[3 * CYW43_SAE_PRIME_LEN];
    int ret = sae_write_scalar_element(sae, scalar1, element1, se1);
    if (ret == 0) {
        ret = sae_write_scalar_element(sae, scalar2, element2, se2);
    }
    if (ret == 0) {
        const uint8_t *data[3] = { send_confirm_le, se1, se2 };
        size_t len[3] = { 2, sizeof(se1), sizeof(se2) };
        ret = sae_hmac_sha256(sae->kck, sizeof(sae->kck), 3, data, len, out);
    }
    return ret;
}

/******************************************************************************/
// Public functions

int cyw43_sae_init(cyw43_sae_t *sae, cyw43_sae_rng_t f_rng, void *p_rng) {
    memset(sae, 0, sizeof(*sae));
    mbedtls_ecp_group_init(&sae->grp);
    mbedtls_ecp_point_init(&sae->pwe);
    mbedtls_ecp_point_init(&sae->own_element);
    mbedtls_ecp_point_init(&sae->peer_element);
    mbedtls_mpi_init(&sae->rand);
    mbedtls_mpi_init(&sae->own_scalar);
    mbedtls_mpi_init(&sae->peer_scalar);
    sae->f_rng = f_rng;
    sae->p_rng = p_rng;
    return mbedtls_ecp_group_load(&sae->grp, MBEDTLS_ECP_DP_SECP256R1);
}

void cyw43_sae_deinit(cyw43_sae_t *sae) {
    mbedtls_ecp_group_free(&sae->grp);
    mbedtls_ecp_point_free(&sae->pwe);
    mbedtls_ecp_point_free(&sae->own_element);
    mbedtls_ecp_point_free(&sae->peer_element);
    mbedtls_mpi_free(&sae->rand);
    mbedtls_mpi_free(&sae->own_scalar);
    mbedtls_mpi_free(&sae->peer_scalar);
    mbedtls_platform_zeroize(sae, sizeof(*sae));
}

int cyw43_sae_derive_pwe(cyw43_sae_t *sae, const uint8_t *addr1, const uint8_t *addr2,
    const uint8_t *password, size_t password_len) {
    if (password_len == 0 || password_len > CYW43_SAE_MAX_PASSWORD_LEN) {
        return MBEDTLS_ERR_ECP_BAD_INPUT_DATA;
    }

    int ret;
    mbedtls_mpi exp_lgr, exp_sqrt, tmp, x, y;
    mbedtls_mpi_init(&exp_lgr);
    mbedtls_mpi_init(&exp_sqrt);
    mbedtls_mpi_init(&tmp);
    mbedtls_mpi_init(&x);
    mbedtls_mpi_init(&y);

    uint8_t prime_bin[CYW43_SAE_PRIME_LEN];
    uint8_t qr_bin[CYW43_SAE_PRIME_LEN];
    uint8_t qnr_bin[CYW43_SAE_PRIME_LEN];
    uint8_t x_bin[CYW43_SAE_PRIME_LEN];
    uint8_t x_cand_bin[CYW43_SAE_PRIME_LEN];
    uint8_t pwd_seed[32];
    uint8_t addrs[12];
    uint8_t stub_password[CYW43_SAE_MAX_PASSWORD_LEN];
    uint8_t tmp_password[CYW43_SAE_MAX_PASSWORD_LEN];
    uint8_t point_bin[SAE_POINT_BIN_LEN];
    uint8_t found = 0; // 0x00 or 0xff, used as a constant-time mask
    uint8_t pwd_seed_odd = 0;
    memset(x_bin, 0, sizeof(x_bin));

    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&sae->grp.P, prime_bin, sizeof(prime_bin)));

    // Exponents for the Legendre symbol, (p - 1) / 2, and the square root, (p + 1) / 4.  The
    // latter works because p = 3 mod 4 for P-256.
    MBEDTLS_MPI_CHK(mbedtls_mpi_sub_int(&exp_lgr, &sae->grp.P, 1));
    MBEDTLS_MPI_CHK(mbedtls_mpi_shift_r(&exp_lgr, 1));
    MBEDTLS_MPI_CHK(mbedtls_mpi_add_int(&exp_sqrt, &sae->grp.P, 1));
    MBEDTLS_MPI_CHK(mbedtls_mpi_shift_r(&exp_sqrt, 2));

    // Pick a random quadratic residue and non-residue, for blinding.
    {
        unsigned int have_qr = 0, have_qnr = 0;
        for (int i = 0; i < 100 && !(have_qr && have_qnr); ++i) {
            unsigned int is_one, is_minus_one;
            MBEDTLS_MPI_CHK(mbedtls_mpi_random(&tmp, 1, &sae->grp.P, sae->f_rng, sae->p_rng));
            MBEDTLS_MPI_CHK(sae_legendre(sae, &tmp, &exp_lgr, &is_one, &is_minus_one));
            if (is_one && !have_qr) {
                MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&tmp, qr_bin, sizeof(qr_bin)));
                have_qr = 1;
            } else if (is_minus_one && !have_qnr) {
                MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&tmp, qnr_bin, sizeof(qnr_bin)));
                have_qnr = 1;
            }
        }
        if (!(have_qr && have_qnr)) {
            ret = MBEDTLS_ERR_ECP_RANDOM_FAILED;
            goto cleanup;
        }
    }

    // Once the password element has been found, the remaining iterations use a random password.
    ret = sae->f_rng(sae->p_rng, stub_password, password_len);
    if (ret != 0) {
        goto cleanup;
    }

    // The HMAC key is MAX(addr1, addr2) || MIN(addr1, addr2).
    sae_max_min_addr(addr1, addr2, addrs);
    sae->h2e = false;

    for (unsigned int counter = 1; counter <= SAE_PWE_MIN_ITER || !found; ++counter) {
        if (counter > SAE_PWE_MAX_ITER) {
            ret = MBEDTLS_ERR_ECP_RANDOM_FAILED;
            goto cleanup;
        }

        // pwd-seed = HMAC-SHA256(addrs, password || counter)
        uint8_t counter8 = counter;
        sae_ct_select(found, stub_password, password, tmp_password, password_len);
        const uint8_t *data[2] = { tmp_password, &counter8 };
        size_t len[2] = { password_len, 1 };
        MBEDTLS_MPI_CHK(sae_hmac_sha256(addrs, sizeof(addrs), 2, data, len, pwd_seed));

        // pwd-value = KDF-256(pwd-seed, "SAE Hunting and Pecking", p)
        MBEDTLS_MPI_CHK(sae_kdf_sha256(pwd_seed, "SAE Hunting and Pecking",
            prime_bin, sizeof(prime_bin), x_cand_bin, sizeof(x_cand_bin)));

        // The candidate is valid if pwd-value < p and pwd-value^3 + a.pwd-value + b is a
        // quadratic residue.  Do all the work even if pwd-value >= p.
        unsigned int in_range = sae_ct_lt(x_cand_bin, prime_bin, sizeof(prime_bin));
        unsigned int is_qr;
        MBEDTLS_MPI_CHK(mbedtls_mpi_read_binary(&x, x_cand_bin, sizeof(x_cand_bin)));
        MBEDTLS_MPI_CHK(sae_compute_y_sqr(sae, &x, &tmp));
        MBEDTLS_MPI_CHK(sae_is_qr_blind(sae, &tmp, qr_bin, qnr_bin, &exp_lgr, &is_qr));
        unsigned int res = in_range & is_qr;

        // Keep the first candidate that works, without branching on whether this one did.
        sae_ct_select(found, x_bin, x_cand_bin, x_bin, sizeof(x_bin));
        pwd_seed_odd = (pwd_seed_odd & found) | ((pwd_seed[31] & 1) & ~found);
        found |= (uint8_t)(0u - res);
    }

    // y = sqrt(x^3 + a.x + b), choosing the root whose parity matches pwd-seed.
    MBEDTLS_MPI_CHK(mbedtls_mpi_read_binary(&x, x_bin, sizeof(x_bin)));
    MBEDTLS_MPI_CHK(sae_compute_y_sqr(sae, &x, &tmp));
    MBEDTLS_MPI_CHK(mbedtls_mpi_exp_mod(&y, &tmp, &exp_sqrt, &sae->grp.P, NULL));
    {
        uint8_t y_bin[CYW43_SAE_PRIME_LEN];
        uint8_t neg_y_bin[CYW43_SAE_PRIME_LEN];
        MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&y, y_bin, sizeof(y_bin)));
        MBEDTLS_MPI_CHK(mbedtls_mpi_sub_mpi(&tmp, &sae->grp.P, &y));
        MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&tmp, neg_y_bin, sizeof(neg_y_bin)));
        uint8_t same = (uint8_t)(0u - (unsigned int)(((y_bin[31] ^ pwd_seed_odd) & 1) ^ 1));
        point_bin[0] = 0x04;
        memcpy(point_bin + 1, x_bin, CYW43_SAE_PRIME_LEN);
        sae_ct_select(same, y_bin, neg_y_bin, point_bin + 1 + CYW43_SAE_PRIME_LEN, CYW43_SAE_PRIME_LEN);
    }
    MBEDTLS_MPI_CHK(mbedtls_ecp_point_read_binary(&sae->grp, &sae->pwe, point_bin, sizeof(point_bin)));
    MBEDTLS_MPI_CHK(mbedtls_ecp_check_pubkey(&sae->grp, &sae->pwe));

cleanup:
    mbedtls_mpi_free(&exp_lgr);
    mbedtls_mpi_free(&exp_sqrt);
    mbedtls_mpi_free(&tmp);
    mbedtls_mpi_free(&x);
    mbedtls_mpi_free(&y);
    mbedtls_platform_zeroize(x_bin, sizeof(x_bin));
    mbedtls_platform_zeroize(x_cand_bin, sizeof(x_cand_bin));
    mbedtls_platform_zeroize(pwd_seed, sizeof(pwd_seed));
    mbedtls_platform_zeroize(tmp_password, sizeof(tmp_password));
    mbedtls_platform_zeroize(point_bin, sizeof(point_bin));
    return ret;
}

// The simplified SWU method (12.4.4.2.3): map u, in [0, p - 1], to a point on the curve, written to
// point_bin as 0x04 || x || y.  Choices that depend on u are made without branching.
static int sae_sswu(cyw43_sae_t *sae, const mbedtls_mpi *u, uint8_t *point_bin) {
    const mbedtls_mpi *P = &sae->grp.P;
    int ret;
    mbedtls_mpi z, a, u2, m, t, x1a, x1b, x1, x2, gx1, gx2, v, y, tmp;
    mbedtls_mpi *all[] = { &z, &a, &u2, &m, &t, &x1a, &x1b, &x1, &x2, &gx1, &gx2, &v, &y, &tmp };
    for (size_t i = 0; i < SAE_ARRAY_SIZE(all); ++i) {
        mbedtls_mpi_init(all[i]);
    }
    uint8_t bin1[CYW43_SAE_PRIME_LEN];
    uint8_t bin2[CYW43_SAE_PRIME_LEN];
    uint8_t bin[CYW43_SAE_PRIME_LEN];

    // z = -10 mod p, a = -3 mod p
    MBEDTLS_MPI_CHK(mbedtls_mpi_sub_int(&z, P, -SAE_SSWU_Z));
    MBEDTLS_MPI_CHK(mbedtls_mpi_sub_int(&a, P, 3));

    // m = z^2.u^4 + z.u^2 = t + t^2, where t = z.u^2
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&u2, u, u));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&u2, &u2, P));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&tmp, &z, &u2));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&tmp, &tmp, P));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&m, &tmp, &tmp));
    MBEDTLS_MPI_CHK(mbedtls_mpi_add_mpi(&m, &m, &tmp));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&m, &m, P));

    // l = CEQ(m, 0); t = inverse(m), as m^(p - 2), which is 0 if m is 0.
    unsigned int m_is_zero = mbedtls_mpi_cmp_int(&m, 0) == 0;
    MBEDTLS_MPI_CHK(mbedtls_mpi_sub_int(&tmp, P, 2));
    MBEDTLS_MPI_CHK(mbedtls_mpi_exp_mod(&t, &m, &tmp, P, NULL));

    // x1a = b / (z.a)
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&tmp, &z, &a));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&tmp, &tmp, P));
    MBEDTLS_MPI_CHK(mbedtls_mpi_inv_mod(&tmp, &tmp, P));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&x1a, &sae->grp.B, &tmp));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&x1a, &x1a, P));

    // x1b = (-b / a).(1 + t)
    MBEDTLS_MPI_CHK(mbedtls_mpi_inv_mod(&tmp, &a, P));
    MBEDTLS_MPI_CHK(mbedtls_mpi_sub_mpi(&x1b, P, &sae->grp.B));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&x1b, &x1b, &tmp));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&x1b, &x1b, P));
    MBEDTLS_MPI_CHK(mbedtls_mpi_add_int(&tmp, &t, 1));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&x1b, &x1b, &tmp));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&x1b, &x1b, P));

    // x1 = CSEL(l, x1a, x1b)
    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&x1a, bin1, sizeof(bin1)));
    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&x1b, bin2, sizeof(bin2)));
    sae_ct_select((uint8_t)(0u - m_is_zero), bin1, bin2, bin, sizeof(bin));
    MBEDTLS_MPI_CHK(mbedtls_mpi_read_binary(&x1, bin, sizeof(bin)));

    // gx1 = x1^3 + a.x1 + b; x2 = z.u^2.x1; gx2 = x2^3 + a.x2 + b
    MBEDTLS_MPI_CHK(sae_compute_y_sqr(sae, &x1, &gx1));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&x2, &z, &u2));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&x2, &x2, P));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&x2, &x2, &x1));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&x2, &x2, P));
    MBEDTLS_MPI_CHK(sae_compute_y_sqr(sae, &x2, &gx2));

    // l = gx1 is a quadratic residue: gx1^((p - 1) / 2) is 0 or 1.
    MBEDTLS_MPI_CHK(mbedtls_mpi_sub_int(&tmp, P, 1));
    MBEDTLS_MPI_CHK(mbedtls_mpi_shift_r(&tmp, 1));
    MBEDTLS_MPI_CHK(mbedtls_mpi_exp_mod(&v, &gx1, &tmp, P, NULL));
    unsigned int is_qr = mbedtls_mpi_cmp_int(&v, 1) <= 0;
    uint8_t qr_mask = (uint8_t)(0u - is_qr);

    // v = CSEL(l, gx1, gx2); x = CSEL(l, x1, x2), into point_bin
    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&gx1, bin1, sizeof(bin1)));
    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&gx2, bin2, sizeof(bin2)));
    sae_ct_select(qr_mask, bin1, bin2, bin, sizeof(bin));
    MBEDTLS_MPI_CHK(mbedtls_mpi_read_binary(&v, bin, sizeof(bin)));
    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&x1, bin1, sizeof(bin1)));
    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&x2, bin2, sizeof(bin2)));
    point_bin[0] = 0x04;
    sae_ct_select(qr_mask, bin1, bin2, point_bin + 1, CYW43_SAE_PRIME_LEN);

    // y = sqrt(v) = v^((p + 1) / 4), as p = 3 mod 4
    MBEDTLS_MPI_CHK(mbedtls_mpi_add_int(&tmp, P, 1));
    MBEDTLS_MPI_CHK(mbedtls_mpi_shift_r(&tmp, 2));
    MBEDTLS_MPI_CHK(mbedtls_mpi_exp_mod(&y, &v, &tmp, P, NULL));

    // P = CSEL(CEQ(LSB(u), LSB(y)), (x, y), (x, p - y))
    unsigned int same = (mbedtls_mpi_get_bit(u, 0) ^ mbedtls_mpi_get_bit(&y, 0)) ^ 1;
    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&y, bin1, sizeof(bin1)));
    MBEDTLS_MPI_CHK(mbedtls_mpi_sub_mpi(&tmp, P, &y));
    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&tmp, bin2, sizeof(bin2)));
    sae_ct_select((uint8_t)(0u - same), bin1, bin2, point_bin + 1 + CYW43_SAE_PRIME_LEN, CYW43_SAE_PRIME_LEN);

cleanup:
    for (size_t i = 0; i < SAE_ARRAY_SIZE(all); ++i) {
        mbedtls_mpi_free(all[i]);
    }
    mbedtls_platform_zeroize(bin1, sizeof(bin1));
    mbedtls_platform_zeroize(bin2, sizeof(bin2));
    mbedtls_platform_zeroize(bin, sizeof(bin));
    return ret;
}

int cyw43_sae_derive_pwe_h2e(cyw43_sae_t *sae, const uint8_t *addr1, const uint8_t *addr2,
    const uint8_t *ssid, size_t ssid_len, const uint8_t *password, size_t password_len,
    const uint8_t *identifier, size_t identifier_len) {
    if (password_len == 0 || password_len > CYW43_SAE_MAX_PASSWORD_LEN) {
        return MBEDTLS_ERR_ECP_BAD_INPUT_DATA;
    }

    static const char *const labels[2] = { "SAE Hash to Element u1 P1", "SAE Hash to Element u2 P2" };
    int ret;
    mbedtls_ecp_point p1, p2, pt;
    mbedtls_mpi u, val, one, order_minus_one;
    mbedtls_ecp_point_init(&p1);
    mbedtls_ecp_point_init(&p2);
    mbedtls_ecp_point_init(&pt);
    mbedtls_mpi_init(&u);
    mbedtls_mpi_init(&val);
    mbedtls_mpi_init(&one);
    mbedtls_mpi_init(&order_minus_one);
    uint8_t pwd_seed[32];
    uint8_t pwd_value[SAE_H2E_PWD_VALUE_LEN];
    uint8_t point_bin[SAE_POINT_BIN_LEN];
    uint8_t addrs[12];
    uint8_t hash[32];

    // pwd-seed = HKDF-Extract(ssid, password || identifier)
    {
        const uint8_t *data[2] = { password, identifier };
        size_t len[2] = { password_len, identifier_len };
        MBEDTLS_MPI_CHK(sae_hmac_sha256(ssid, ssid_len, identifier_len > 0 ? 2 : 1, data, len, pwd_seed));
    }

    // Pi = SSWU(HKDF-Expand(pwd-seed, label_i, len) mod p), for i = 1, 2
    for (int i = 0; i < 2; ++i) {
        MBEDTLS_MPI_CHK(sae_hkdf_expand_sha256(pwd_seed, labels[i], pwd_value, sizeof(pwd_value)));
        MBEDTLS_MPI_CHK(mbedtls_mpi_read_binary(&u, pwd_value, sizeof(pwd_value)));
        MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&u, &u, &sae->grp.P));
        MBEDTLS_MPI_CHK(sae_sswu(sae, &u, point_bin));
        MBEDTLS_MPI_CHK(mbedtls_ecp_point_read_binary(&sae->grp, i == 0 ? &p1 : &p2, point_bin, sizeof(point_bin)));
    }

    // PT = P1 + P2
    MBEDTLS_MPI_CHK(mbedtls_mpi_lset(&one, 1));
    MBEDTLS_MPI_CHK(mbedtls_ecp_muladd(&sae->grp, &pt, &one, &p1, &one, &p2));
    if (mbedtls_ecp_is_zero(&pt)) {
        ret = MBEDTLS_ERR_ECP_INVALID_KEY;
        goto cleanup;
    }

    // val = HKDF-Extract(<0>32, MAX(addr1, addr2) || MIN(addr1, addr2)) mod (r - 1) + 1
    {
        uint8_t zero[32];
        memset(zero, 0, sizeof(zero));
        sae_max_min_addr(addr1, addr2, addrs);
        const uint8_t *data[1] = { addrs };
        size_t len[1] = { sizeof(addrs) };
        MBEDTLS_MPI_CHK(sae_hmac_sha256(zero, sizeof(zero), 1, data, len, hash));
    }
    MBEDTLS_MPI_CHK(mbedtls_mpi_read_binary(&val, hash, sizeof(hash)));
    MBEDTLS_MPI_CHK(mbedtls_mpi_sub_int(&order_minus_one, &sae->grp.N, 1));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&val, &val, &order_minus_one));
    MBEDTLS_MPI_CHK(mbedtls_mpi_add_int(&val, &val, 1));

    // PWE = val * PT
    MBEDTLS_MPI_CHK(mbedtls_ecp_mul(&sae->grp, &sae->pwe, &val, &pt, sae->f_rng, sae->p_rng));
    MBEDTLS_MPI_CHK(mbedtls_ecp_check_pubkey(&sae->grp, &sae->pwe));
    sae->h2e = true;

cleanup:
    mbedtls_ecp_point_free(&p1);
    mbedtls_ecp_point_free(&p2);
    mbedtls_ecp_point_free(&pt);
    mbedtls_mpi_free(&u);
    mbedtls_mpi_free(&val);
    mbedtls_mpi_free(&one);
    mbedtls_mpi_free(&order_minus_one);
    mbedtls_platform_zeroize(pwd_seed, sizeof(pwd_seed));
    mbedtls_platform_zeroize(pwd_value, sizeof(pwd_value));
    mbedtls_platform_zeroize(point_bin, sizeof(point_bin));
    mbedtls_platform_zeroize(hash, sizeof(hash));
    return ret;
}

// Compute our commit scalar, (rand + mask) mod r, and element, inverse(mask * PWE), from sae->rand
// and the given mask.
static int sae_compute_commit(cyw43_sae_t *sae, const mbedtls_mpi *mask) {
    int ret;
    mbedtls_mpi tmp;
    mbedtls_mpi_init(&tmp);
    uint8_t point_bin[SAE_POINT_BIN_LEN];
    size_t olen;

    MBEDTLS_MPI_CHK(mbedtls_mpi_add_mpi(&sae->own_scalar, &sae->rand, mask));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&sae->own_scalar, &sae->own_scalar, &sae->grp.N));
    if (mbedtls_mpi_cmp_int(&sae->own_scalar, 1) <= 0) {
        ret = MBEDTLS_ERR_ECP_INVALID_KEY;
        goto cleanup;
    }

    MBEDTLS_MPI_CHK(mbedtls_ecp_mul(&sae->grp, &sae->own_element, mask, &sae->pwe, sae->f_rng, sae->p_rng));

    // Invert the element: (x, y) -> (x, p - y).
    MBEDTLS_MPI_CHK(mbedtls_ecp_point_write_binary(&sae->grp, &sae->own_element,
        MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, point_bin, sizeof(point_bin)));
    MBEDTLS_MPI_CHK(mbedtls_mpi_read_binary(&tmp, point_bin + 1 + CYW43_SAE_PRIME_LEN, CYW43_SAE_PRIME_LEN));
    MBEDTLS_MPI_CHK(mbedtls_mpi_sub_mpi(&tmp, &sae->grp.P, &tmp));
    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&tmp, point_bin + 1 + CYW43_SAE_PRIME_LEN, CYW43_SAE_PRIME_LEN));
    MBEDTLS_MPI_CHK(mbedtls_ecp_point_read_binary(&sae->grp, &sae->own_element, point_bin, sizeof(point_bin)));

cleanup:
    mbedtls_mpi_free(&tmp);
    return ret;
}

int cyw43_sae_generate_commit(cyw43_sae_t *sae) {
    int ret;
    mbedtls_mpi mask;
    mbedtls_mpi_init(&mask);

    // Pick rand and mask in [2, r - 1] such that (rand + mask) mod r > 1.
    for (int i = 0; i < 100; ++i) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_random(&sae->rand, 2, &sae->grp.N, sae->f_rng, sae->p_rng));
        MBEDTLS_MPI_CHK(mbedtls_mpi_random(&mask, 2, &sae->grp.N, sae->f_rng, sae->p_rng));
        ret = sae_compute_commit(sae, &mask);
        if (ret != MBEDTLS_ERR_ECP_INVALID_KEY) {
            break;
        }
    }

cleanup:
    mbedtls_mpi_free(&mask);
    return ret;
}

int cyw43_sae_set_commit(cyw43_sae_t *sae, const uint8_t *rand, const uint8_t *mask_bin) {
    int ret;
    mbedtls_mpi mask;
    mbedtls_mpi_init(&mask);
    MBEDTLS_MPI_CHK(mbedtls_mpi_read_binary(&sae->rand, rand, CYW43_SAE_PRIME_LEN));
    MBEDTLS_MPI_CHK(mbedtls_mpi_read_binary(&mask, mask_bin, CYW43_SAE_PRIME_LEN));
    ret = sae_compute_commit(sae, &mask);
cleanup:
    mbedtls_mpi_free(&mask);
    return ret;
}

size_t cyw43_sae_write_commit(cyw43_sae_t *sae, uint8_t *buf, const uint8_t *token, size_t token_len) {
    if (token_len > 254) {
        return 0;
    }
    buf[0] = CYW43_SAE_GROUP;
    buf[1] = 0;
    size_t n = 2;
    if (!sae->h2e && token_len > 0) {
        memcpy(buf + n, token, token_len);
        n += token_len;
    }
    if (sae_write_scalar_element(sae, &sae->own_scalar, &sae->own_element, buf + n) != 0) {
        return 0;
    }
    n += 3 * CYW43_SAE_PRIME_LEN;
    if (sae->h2e && token_len > 0) {
        buf[n] = SAE_EID_EXTENSION;
        buf[n + 1] = 1 + token_len;
        buf[n + 2] = SAE_EID_EXT_ANTI_CLOGGING_TOKEN;
        memcpy(buf + n + 3, token, token_len);
        n += CYW43_SAE_TOKEN_CONTAINER_HDR_LEN + token_len;
    }
    return n;
}

int cyw43_sae_process_commit(cyw43_sae_t *sae, const uint8_t *buf, size_t len) {
    if (len < 2) {
        return CYW43_SAE_STATUS_UNSPECIFIED_FAILURE;
    }
    if ((buf[0] | buf[1] << 8) != CYW43_SAE_GROUP) {
        return CYW43_SAE_STATUS_UNSUPP_FINITE_CYCLIC_GROUP;
    }
    if (len < CYW43_SAE_COMMIT_LEN) {
        return CYW43_SAE_STATUS_UNSPECIFIED_FAILURE;
    }

    int ret;
    int status = CYW43_SAE_STATUS_UNSPECIFIED_FAILURE;
    mbedtls_ecp_point T, K;
    mbedtls_mpi one, sum;
    mbedtls_ecp_point_init(&T);
    mbedtls_ecp_point_init(&K);
    mbedtls_mpi_init(&one);
    mbedtls_mpi_init(&sum);
    uint8_t prime_bin[CYW43_SAE_PRIME_LEN];
    uint8_t point_bin[SAE_POINT_BIN_LEN];
    uint8_t k[CYW43_SAE_PRIME_LEN];
    uint8_t keyseed[32];
    uint8_t val[CYW43_SAE_PRIME_LEN];
    uint8_t keys[CYW43_SAE_KCK_LEN + CYW43_SAE_PMK_LEN];
    size_t olen;

    const uint8_t *scalar_bin = buf + 2;
    const uint8_t *element_bin = buf + 2 + CYW43_SAE_PRIME_LEN;

    // The peer's scalar must satisfy 1 < scalar < r.
    MBEDTLS_MPI_CHK(mbedtls_mpi_read_binary(&sae->peer_scalar, scalar_bin, CYW43_SAE_PRIME_LEN));
    if (mbedtls_mpi_cmp_int(&sae->peer_scalar, 1) <= 0 || mbedtls_mpi_cmp_mpi(&sae->peer_scalar, &sae->grp.N) >= 0) {
        goto cleanup;
    }

    // The peer's element must have coordinates less than p and lie on the curve.
    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&sae->grp.P, prime_bin, sizeof(prime_bin)));
    if (memcmp(element_bin, prime_bin, CYW43_SAE_PRIME_LEN) >= 0
        || memcmp(element_bin + CYW43_SAE_PRIME_LEN, prime_bin, CYW43_SAE_PRIME_LEN) >= 0) {
        goto cleanup;
    }
    point_bin[0] = 0x04;
    memcpy(point_bin + 1, element_bin, 2 * CYW43_SAE_PRIME_LEN);
    MBEDTLS_MPI_CHK(mbedtls_ecp_point_read_binary(&sae->grp, &sae->peer_element, point_bin, sizeof(point_bin)));
    if (mbedtls_ecp_check_pubkey(&sae->grp, &sae->peer_element) != 0) {
        goto cleanup;
    }

    // Reject our own commit reflected back at us.
    if (mbedtls_mpi_cmp_mpi(&sae->peer_scalar, &sae->own_scalar) == 0
        && mbedtls_ecp_point_cmp(&sae->peer_element, &sae->own_element) == 0) {
        goto cleanup;
    }

    // K = rand * (peer_scalar * PWE + peer_element), which must not be the point at infinity.
    MBEDTLS_MPI_CHK(mbedtls_mpi_lset(&one, 1));
    MBEDTLS_MPI_CHK(mbedtls_ecp_mul(&sae->grp, &T, &sae->peer_scalar, &sae->pwe, sae->f_rng, sae->p_rng));
    MBEDTLS_MPI_CHK(mbedtls_ecp_muladd(&sae->grp, &T, &one, &T, &one, &sae->peer_element));
    if (mbedtls_ecp_is_zero(&T)) {
        goto cleanup;
    }
    MBEDTLS_MPI_CHK(mbedtls_ecp_mul(&sae->grp, &K, &sae->rand, &T, sae->f_rng, sae->p_rng));
    if (mbedtls_ecp_is_zero(&K)) {
        goto cleanup;
    }

    // k = x coordinate of K
    MBEDTLS_MPI_CHK(mbedtls_ecp_point_write_binary(&sae->grp, &K, MBEDTLS_ECP_PF_UNCOMPRESSED,
        &olen, point_bin, sizeof(point_bin)));
    memcpy(k, point_bin + 1, sizeof(k));

    // keyseed = HMAC-SHA256(<0>32, k)
    {
        uint8_t zero[32];
        memset(zero, 0, sizeof(zero));
        const uint8_t *data[1] = { k };
        size_t len1[1] = { sizeof(k) };
        MBEDTLS_MPI_CHK(sae_hmac_sha256(zero, sizeof(zero), 1, data, len1, keyseed));
    }

    // KCK || PMK = KDF-512(keyseed, "SAE KCK and PMK", (scalar + peer_scalar) mod r)
    // PMKID = L((scalar + peer_scalar) mod r, 0, 128)
    MBEDTLS_MPI_CHK(mbedtls_mpi_add_mpi(&sum, &sae->own_scalar, &sae->peer_scalar));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&sum, &sum, &sae->grp.N));
    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&sum, val, sizeof(val)));
    MBEDTLS_MPI_CHK(sae_kdf_sha256(keyseed, "SAE KCK and PMK", val, sizeof(val), keys, sizeof(keys)));
    memcpy(sae->kck, keys, CYW43_SAE_KCK_LEN);
    memcpy(sae->pmk, keys + CYW43_SAE_KCK_LEN, CYW43_SAE_PMK_LEN);
    memcpy(sae->pmkid, val, CYW43_SAE_PMKID_LEN);
    status = CYW43_SAE_STATUS_SUCCESS;

cleanup:
    (void)ret;
    mbedtls_ecp_point_free(&T);
    mbedtls_ecp_point_free(&K);
    mbedtls_mpi_free(&one);
    mbedtls_mpi_free(&sum);
    mbedtls_platform_zeroize(point_bin, sizeof(point_bin));
    mbedtls_platform_zeroize(k, sizeof(k));
    mbedtls_platform_zeroize(keyseed, sizeof(keyseed));
    mbedtls_platform_zeroize(keys, sizeof(keys));
    return status;
}

size_t cyw43_sae_write_confirm(cyw43_sae_t *sae, uint8_t *buf) {
    if (sae->send_confirm < 0xffff) {
        sae->send_confirm += 1;
    }
    buf[0] = sae->send_confirm & 0xff;
    buf[1] = sae->send_confirm >> 8;
    if (sae_compute_confirm(sae, buf, &sae->own_scalar, &sae->own_element,
        &sae->peer_scalar, &sae->peer_element, buf + 2) != 0) {
        return 0;
    }
    return CYW43_SAE_CONFIRM_LEN;
}

int cyw43_sae_check_confirm(cyw43_sae_t *sae, const uint8_t *buf, size_t len) {
    if (len < CYW43_SAE_CONFIRM_LEN) {
        return CYW43_SAE_STATUS_UNSPECIFIED_FAILURE;
    }
    uint8_t verifier[CYW43_SAE_KCK_LEN];
    if (sae_compute_confirm(sae, buf, &sae->peer_scalar, &sae->peer_element,
        &sae->own_scalar, &sae->own_element, verifier) != 0) {
        return CYW43_SAE_STATUS_UNSPECIFIED_FAILURE;
    }
    if (mbedtls_ct_memcmp(verifier, buf + 2, sizeof(verifier)) != 0) {
        return CYW43_SAE_STATUS_UNSPECIFIED_FAILURE;
    }
    return CYW43_SAE_STATUS_SUCCESS;
}


/******************************************************************************/
// Station state machine

#define SAE_STA_STATE_IDLE      (0) // not doing SAE
#define SAE_STA_STATE_WAIT_REQ  (1) // waiting for the firmware to ask for SAE
#define SAE_STA_STATE_COMMITTED (2) // sent our commit, waiting for the AP's
#define SAE_STA_STATE_CONFIRMED (3) // sent our confirm, waiting for the AP's
#define SAE_STA_STATE_DONE      (4) // finished successfully
#define SAE_STA_STATE_FAILED    (5) // finished unsuccessfully

#define SAE_STA_PEND_REQ        (0x01)
#define SAE_STA_PEND_ABORT      (0x02)
#define SAE_STA_PEND_TX_FAIL    (0x04)

// Flags in the WLC_E_EXT_AUTH_REQ event.
#define SAE_EXT_AUTH_START      (1)

// Layout of the WLC_E_EXT_AUTH_REQ event payload (wl_ext_auth_evt_t, version 1).
#define SAE_EV_REQ_BSSID_OFS    (2)
#define SAE_EV_REQ_SSID_LEN_OFS (8)
#define SAE_EV_REQ_SSID_OFS     (12)
#define SAE_EV_REQ_LEN          (12 + 32)

// WLC_E_EXT_AUTH_FRAME_RX has a wl_rx_mgmt_data_t header, then the whole 802.11 frame.
#define SAE_EV_RX_HDR_LEN       (16)
#define SAE_80211_HDR_LEN       (24)
#define SAE_80211_FC_AUTH       (0x00b0)
#define SAE_80211_FC_BEACON     (0x0080)
#define SAE_80211_FC_PROBE_RESP (0x0050)

// Beacons and probe responses: timestamp, beacon interval and capabilities come before the
// elements.
#define SAE_BEACON_FIXED_LEN    (12)

// Elements that say whether an AP supports hash-to-element: the RSNXE with its "SAE hash-to-element"
// bit, or the "SAE hash-to-element only" BSS membership selector (123) in the rates.
#define SAE_EID_SUPP_RATES      (1)
#define SAE_EID_EXT_SUPP_RATES  (50)
#define SAE_EID_RSNX            (244)
#define SAE_RSNX_CAPAB_SAE_H2E  (0x20)
#define SAE_BSS_MEMBERSHIP_SELECTOR_SAE_H2E_ONLY (0x80 | 123)

static inline uint16_t sae_get_le16(const uint8_t *buf) {
    return buf[0] | buf[1] << 8;
}

static inline void sae_put_le16(uint8_t *buf, uint16_t x) {
    buf[0] = x;
    buf[1] = x >> 8;
}

// Whether the elements in a beacon or probe response say that the AP supports hash-to-element.
static bool sae_ies_have_h2e(const uint8_t *ies, size_t len) {
    while (len >= 2 && (size_t)2 + ies[1] <= len) {
        uint8_t id = ies[0];
        uint8_t n = ies[1];
        const uint8_t *data = ies + 2;
        if (id == SAE_EID_RSNX && n >= 1 && (data[0] & SAE_RSNX_CAPAB_SAE_H2E)) {
            return true;
        }
        if (id == SAE_EID_SUPP_RATES || id == SAE_EID_EXT_SUPP_RATES) {
            for (uint8_t i = 0; i < n; ++i) {
                if (data[i] == SAE_BSS_MEMBERSHIP_SELECTOR_SAE_H2E_ONLY) {
                    return true;
                }
            }
        }
        ies += 2 + n;
        len -= 2 + n;
    }
    return false;
}

static bool sae_sta_is_no_h2e_ssid(cyw43_sae_sta_t *sta, size_t ssid_len, const uint8_t *ssid) {
    return sta->no_h2e_ssid_len != 0 && sta->no_h2e_ssid_len == ssid_len && memcmp(sta->no_h2e_ssid, ssid, ssid_len) == 0;
}

static void sae_sta_set_no_h2e_ssid(cyw43_sae_sta_t *sta, bool no_h2e) {
    if (no_h2e) {
        sta->no_h2e_ssid_len = sta->ssid_len;
        memcpy(sta->no_h2e_ssid, sta->ssid, sta->ssid_len);
    } else if (sae_sta_is_no_h2e_ssid(sta, sta->ssid_len, sta->ssid)) {
        sta->no_h2e_ssid_len = 0;
    }
}

void cyw43_sae_sta_init(cyw43_sae_sta_t *sta, const cyw43_sae_sta_callbacks_t *cb, void *cb_ctx,
    cyw43_sae_rng_t f_rng, void *p_rng) {
    memset(sta, 0, sizeof(*sta));
    sta->cb = cb;
    sta->cb_ctx = cb_ctx;
    sta->f_rng = f_rng;
    sta->p_rng = p_rng;
}

static void sae_sta_set_timer(cyw43_sae_sta_t *sta, uint32_t ms) {
    if (sta->cb->set_timer != NULL) {
        sta->cb->set_timer(sta->cb_ctx, ms);
    }
}

// End the current exchange, if any, freeing resources and clearing secrets.
static void sae_sta_end_exchange(cyw43_sae_sta_t *sta) {
    sae_sta_set_timer(sta, 0);
    if (sta->sae_active) {
        cyw43_sae_deinit(&sta->sae);
        sta->sae_active = false;
    }
    mbedtls_platform_zeroize(sta->tx_buf, sizeof(sta->tx_buf));
    mbedtls_platform_zeroize(sta->work_buf, sizeof(sta->work_buf));
    sta->tx_len = 0;
    sta->token_len = 0;
}

int cyw43_sae_sta_start(cyw43_sae_sta_t *sta, const uint8_t *own_addr, const uint8_t *password, size_t password_len) {
    cyw43_sae_sta_stop(sta);
    if (password_len == 0 || password_len > CYW43_SAE_MAX_PASSWORD_LEN) {
        return -1;
    }
    memcpy(sta->own_addr, own_addr, 6);
    memcpy(sta->password, password, password_len);
    sta->password_len = password_len;
    sta->attempts = 0;
    sta->reached_confirmed = 0;
    sta->h2e_fallback_used = false;
    sta->state = SAE_STA_STATE_WAIT_REQ;
    return 0;
}

void cyw43_sae_sta_stop(cyw43_sae_sta_t *sta) {
    sae_sta_end_exchange(sta);
    sta->state = SAE_STA_STATE_IDLE;
    sta->pending = 0;
    sta->rx_count = 0;
    mbedtls_platform_zeroize(sta->rx_buf, sizeof(sta->rx_buf));
    mbedtls_platform_zeroize(sta->password, sizeof(sta->password));
    sta->password_len = 0;
}

bool cyw43_sae_sta_event(cyw43_sae_sta_t *sta, uint32_t event_type, uint32_t status, const uint8_t *data, size_t len) {
    if (sta->state == SAE_STA_STATE_IDLE || sta->state == SAE_STA_STATE_FAILED) {
        return false;
    }

    if (event_type == CYW43_SAE_EV_PROBRESP_MSG) {
        // Remember whether this AP supports hash-to-element, for when the firmware asks for SAE.
        if (len < SAE_EV_RX_HDR_LEN + SAE_80211_HDR_LEN + SAE_BEACON_FIXED_LEN) {
            return false;
        }
        const uint8_t *frame = data + SAE_EV_RX_HDR_LEN;
        uint16_t fc = sae_get_le16(frame) & 0x00fc;
        if (fc != SAE_80211_FC_BEACON && fc != SAE_80211_FC_PROBE_RESP) {
            return false;
        }
        size_t ies_ofs = SAE_EV_RX_HDR_LEN + SAE_80211_HDR_LEN + SAE_BEACON_FIXED_LEN;
        memcpy(sta->beacon_bssid, frame + 16, 6);
        sta->beacon_h2e = sae_ies_have_h2e(data + ies_ofs, len - ies_ofs);
        return false;
    }

    if (event_type == CYW43_SAE_EV_EXT_AUTH_REQ) {
        if (len < SAE_EV_REQ_LEN) {
            return false;
        }
        if (sae_get_le16(data) & SAE_EXT_AUTH_START) {
            uint32_t ssid_len = data[SAE_EV_REQ_SSID_LEN_OFS] | data[SAE_EV_REQ_SSID_LEN_OFS + 1] << 8;
            if (ssid_len > 32 || data[SAE_EV_REQ_SSID_LEN_OFS + 2] || data[SAE_EV_REQ_SSID_LEN_OFS + 3]) {
                return false;
            }
            memcpy(sta->req_bssid, data + SAE_EV_REQ_BSSID_OFS, 6);
            sta->req_ssid_len = ssid_len;
            memcpy(sta->req_ssid, data + SAE_EV_REQ_SSID_OFS, ssid_len);
            // Use hash-to-element unless the AP's beacon says it can't, or, without a beacon from
            // this AP, an AP with this SSID refused it.  (The firmware tells the AP we support it,
            // and an AP that does too takes hunting-and-pecking as a downgrade.)
            if (sta->h2e_fallback_used) {
                // An AP refused the association after hunting-and-pecking in this join.
                sta->req_h2e = true;
            } else if (memcmp(sta->beacon_bssid, sta->req_bssid, 6) == 0) {
                sta->req_h2e = sta->beacon_h2e;
            } else {
                sta->req_h2e = !sae_sta_is_no_h2e_ssid(sta, sta->req_ssid_len, sta->req_ssid);
            }
            // Frames that arrived before this request belong to an earlier exchange.
            sta->pending = SAE_STA_PEND_REQ;
        } else {
            sta->pending = SAE_STA_PEND_ABORT;
        }
        sta->rx_count = 0;
        return true;
    }

    if (event_type == CYW43_SAE_EV_EXT_AUTH_FRAME_RX) {
        if (len < SAE_EV_RX_HDR_LEN + SAE_80211_HDR_LEN + CYW43_SAE_AUTH_HDR_LEN) {
            return false;
        }
        const uint8_t *frame = data + SAE_EV_RX_HDR_LEN;
        const uint8_t *body = frame + SAE_80211_HDR_LEN;
        size_t body_len = len - SAE_EV_RX_HDR_LEN - SAE_80211_HDR_LEN;
        if ((sae_get_le16(frame) & 0x00fc) != SAE_80211_FC_AUTH
            || memcmp(frame + 10, sta->req_bssid, 6) != 0
            || sae_get_le16(body) != CYW43_SAE_AUTH_ALG
            || body_len > CYW43_SAE_MAX_FRAME_LEN
            || sta->rx_count >= CYW43_SAE_RX_QUEUE_LEN) {
            // Not for us, too long, or the queue is full (the AP will resend).
            return false;
        }
        size_t idx = (sta->rx_head + sta->rx_count) % CYW43_SAE_RX_QUEUE_LEN;
        memcpy(sta->rx_buf[idx], body, body_len);
        sta->rx_len[idx] = body_len;
        sta->rx_count += 1;
        return true;
    }

    if (event_type == CYW43_SAE_EV_MGMT_FRAME_TXSTATUS) {
        if (status != 0 && len >= 4) {
            sta->tx_fail_packet_id = data[0] | data[1] << 8 | data[2] << 16 | (uint32_t)data[3] << 24;
            sta->pending |= SAE_STA_PEND_TX_FAIL;
            return true;
        }
        return false;
    }

    return false;
}

static void sae_sta_finish(cyw43_sae_sta_t *sta, int result) {
    if (result == CYW43_SAE_RESULT_SUCCESS) {
        sta->cb->finish(sta->cb_ctx, result, sta->bssid, sta->ssid_len, sta->ssid, sta->sae.pmk, sta->sae.pmkid);
        sta->state = SAE_STA_STATE_DONE;
        sta->attempts = 0;
        sta->reached_confirmed = 0;
    } else {
        sta->cb->finish(sta->cb_ctx, result, sta->bssid, sta->ssid_len, sta->ssid, NULL, NULL);
        sta->state = SAE_STA_STATE_FAILED;
    }
    sae_sta_end_exchange(sta);
}

static int sae_sta_send(cyw43_sae_sta_t *sta) {
    sta->packet_id += 1;
    return sta->cb->send_auth(sta->cb_ctx, sta->bssid, sta->packet_id, sta->tx_buf, sta->tx_len);
}

// Send the new frame in tx_buf, and wait for the AP to answer it.
static int sae_sta_send_and_wait(cyw43_sae_sta_t *sta) {
    sta->resends = 0;
    sta->retrans = 0;
    sae_sta_set_timer(sta, CYW43_SAE_RETRANS_MS);
    return sae_sta_send(sta);
}

// Build our commit frame, with the current anti-clogging token if any, and send it.
static int sae_sta_send_commit(cyw43_sae_sta_t *sta) {
    sae_put_le16(sta->tx_buf, CYW43_SAE_AUTH_ALG);
    sae_put_le16(sta->tx_buf + 2, 1);
    sae_put_le16(sta->tx_buf + 4, sta->h2e ? CYW43_SAE_STATUS_SAE_HASH_TO_ELEMENT : CYW43_SAE_STATUS_SUCCESS);
    size_t n = cyw43_sae_write_commit(&sta->sae, sta->tx_buf + CYW43_SAE_AUTH_HDR_LEN, sta->token, sta->token_len);
    if (n == 0) {
        return -1;
    }
    sta->tx_len = CYW43_SAE_AUTH_HDR_LEN + n;
    return sae_sta_send_and_wait(sta);
}

// Start a fresh exchange with the AP in sta->bssid: new random values, and our commit.
static void sae_sta_new_exchange(cyw43_sae_sta_t *sta) {
    sae_sta_end_exchange(sta);
    sta->token_reqs = 0;
    sta->heard_from_ap = false;
    sta->sae_active = true;
    int ret = cyw43_sae_init(&sta->sae, sta->f_rng, sta->p_rng);
    if (ret == 0) {
        if (sta->h2e) {
            ret = cyw43_sae_derive_pwe_h2e(&sta->sae, sta->own_addr, sta->bssid, sta->ssid, sta->ssid_len,
                sta->password, sta->password_len, NULL, 0);
        } else {
            ret = cyw43_sae_derive_pwe(&sta->sae, sta->own_addr, sta->bssid, sta->password, sta->password_len);
        }
    }
    if (ret != 0
        || cyw43_sae_generate_commit(&sta->sae) != 0
        || sae_sta_send_commit(sta) != 0) {
        sae_sta_finish(sta, CYW43_SAE_RESULT_FAIL);
        return;
    }
    sta->state = SAE_STA_STATE_COMMITTED;
}

static void sae_sta_handle_req(cyw43_sae_sta_t *sta) {
    if (sta->state == SAE_STA_STATE_COMMITTED || sta->state == SAE_STA_STATE_CONFIRMED) {
        // The previous exchange didn't finish, and the firmware has given up on it.
        if (sta->attempts >= CYW43_SAE_MAX_ATTEMPTS) {
            sae_sta_finish(sta, sta->reached_confirmed ? CYW43_SAE_RESULT_BADAUTH : CYW43_SAE_RESULT_FAIL);
            return;
        }
    }
    sta->attempts += 1;
    memcpy(sta->bssid, sta->req_bssid, 6);
    sta->ssid_len = sta->req_ssid_len;
    memcpy(sta->ssid, sta->req_ssid, sta->ssid_len);
    sta->h2e = sta->req_h2e;
    sta->h2e_refused = false;
    sae_sta_new_exchange(sta);
}

static void sae_sta_handle_rx(cyw43_sae_sta_t *sta, const uint8_t *body, size_t len) {
    uint16_t seq = sae_get_le16(body + 2);
    uint16_t status = sae_get_le16(body + 4);
    sta->heard_from_ap = true;
    body += CYW43_SAE_AUTH_HDR_LEN;
    len -= CYW43_SAE_AUTH_HDR_LEN;

    if (seq == 1 && sta->state == SAE_STA_STATE_COMMITTED) {
        uint16_t commit_status = sta->h2e ? CYW43_SAE_STATUS_SAE_HASH_TO_ELEMENT : CYW43_SAE_STATUS_SUCCESS;
        if (status == CYW43_SAE_STATUS_ANTI_CLOGGING_TOKEN_REQ) {
            // The AP wants our commit again, with this token: group, then the token, which is in
            // an Anti-Clogging Token Container element for hash-to-element.
            const uint8_t *token = body + 2;
            size_t token_len = len >= 2 ? len - 2 : 0;
            bool ok = len >= 2 && sae_get_le16(body) == CYW43_SAE_GROUP;
            if (ok && sta->h2e) {
                ok = token_len >= CYW43_SAE_TOKEN_CONTAINER_HDR_LEN && token[0] == SAE_EID_EXTENSION
                    && token[1] >= 1 && (size_t)2 + token[1] <= token_len
                    && token[2] == SAE_EID_EXT_ANTI_CLOGGING_TOKEN;
                if (ok) {
                    token_len = token[1] - 1;
                    token += CYW43_SAE_TOKEN_CONTAINER_HDR_LEN;
                }
            }
            if (!ok || token_len > CYW43_SAE_MAX_TOKEN_LEN || sta->token_reqs >= CYW43_SAE_MAX_TOKEN_REQ) {
                sae_sta_finish(sta, CYW43_SAE_RESULT_FAIL);
                return;
            }
            sta->token_reqs += 1;
            sta->token_len = token_len;
            memcpy(sta->token, token, token_len);
            if (sae_sta_send_commit(sta) != 0) {
                sae_sta_finish(sta, CYW43_SAE_RESULT_FAIL);
            }
        } else if (status == commit_status) {
            if (cyw43_sae_process_commit(&sta->sae, body, len) != CYW43_SAE_STATUS_SUCCESS) {
                sae_sta_finish(sta, CYW43_SAE_RESULT_FAIL);
                return;
            }
            sae_put_le16(sta->tx_buf, CYW43_SAE_AUTH_ALG);
            sae_put_le16(sta->tx_buf + 2, 2);
            sae_put_le16(sta->tx_buf + 4, CYW43_SAE_STATUS_SUCCESS);
            size_t n = cyw43_sae_write_confirm(&sta->sae, sta->tx_buf + CYW43_SAE_AUTH_HDR_LEN);
            if (n == 0) {
                sae_sta_finish(sta, CYW43_SAE_RESULT_FAIL);
                return;
            }
            sta->tx_len = CYW43_SAE_AUTH_HDR_LEN + n;
            sta->state = SAE_STA_STATE_CONFIRMED;
            sta->reached_confirmed = 1;
            if (sae_sta_send_and_wait(sta) != 0) {
                sae_sta_finish(sta, CYW43_SAE_RESULT_FAIL);
            }
        } else if (sta->h2e && !sta->h2e_refused) {
            // The AP refused hash-to-element (hostapd without it answers "unspecified failure"),
            // or answered with a hunting-and-pecking commit.  Try that straight away, and first
            // for this SSID from now on.
            sta->h2e_refused = true;
            sta->h2e = false;
            sae_sta_set_no_h2e_ssid(sta, true);
            sae_sta_new_exchange(sta);
        } else {
            // The AP refused our commit, for example because it doesn't support group 19, or
            // answered with the other password element method.
            sae_sta_finish(sta, CYW43_SAE_RESULT_FAIL);
        }
    } else if (seq == 2 && sta->state == SAE_STA_STATE_CONFIRMED) {
        if (status == CYW43_SAE_STATUS_SUCCESS
            && cyw43_sae_check_confirm(&sta->sae, body, len) == CYW43_SAE_STATUS_SUCCESS) {
            sae_sta_finish(sta, CYW43_SAE_RESULT_SUCCESS);
        } else {
            // Either the AP rejected our confirm, or its confirm doesn't match ours: the
            // passwords differ.  (Or the AP still has an unfinished exchange with us, from a
            // recent attempt with a wrong password, and is resending its old commit and confirm.
            // The CYW43439 firmware does that for about 5 seconds.)
            sae_sta_finish(sta, CYW43_SAE_RESULT_BADAUTH);
        }
    }
    // Anything else (a repeated commit after we've confirmed, or an unexpected sequence number)
    // is ignored.
}

static void sae_sta_handle_tx_fail(cyw43_sae_sta_t *sta, uint32_t packet_id) {
    if ((sta->state == SAE_STA_STATE_COMMITTED || sta->state == SAE_STA_STATE_CONFIRMED)
        && packet_id == sta->packet_id && sta->resends < CYW43_SAE_MAX_RESEND) {
        sta->resends += 1;
        if (sae_sta_send(sta) != 0) {
            sae_sta_finish(sta, CYW43_SAE_RESULT_FAIL);
        }
    }
}

void cyw43_sae_sta_process(cyw43_sae_sta_t *sta) {
    for (;;) {
        // Collect the pending work with the lock held, then work on it without the lock.
        CYW43_THREAD_ENTER;
        uint8_t pending = sta->pending;
        sta->pending = 0;
        uint32_t tx_fail_packet_id = sta->tx_fail_packet_id;
        size_t rx_len = 0;
        if (!(pending & (SAE_STA_PEND_REQ | SAE_STA_PEND_ABORT)) && sta->rx_count > 0) {
            // Take one received frame at a time, in order.
            rx_len = sta->rx_len[sta->rx_head];
            memcpy(sta->work_buf, sta->rx_buf[sta->rx_head], rx_len);
            sta->rx_head = (sta->rx_head + 1) % CYW43_SAE_RX_QUEUE_LEN;
            sta->rx_count -= 1;
        }
        CYW43_THREAD_EXIT;

        if (pending == 0 && rx_len == 0) {
            break;
        }
        if (sta->state == SAE_STA_STATE_IDLE || sta->state == SAE_STA_STATE_FAILED) {
            continue;
        }

        if (pending & SAE_STA_PEND_ABORT) {
            sae_sta_end_exchange(sta);
            sta->state = SAE_STA_STATE_WAIT_REQ;
        } else if (pending & SAE_STA_PEND_REQ) {
            // A new request makes any other pending work stale.
            sae_sta_handle_req(sta);
        } else {
            if (pending & SAE_STA_PEND_TX_FAIL) {
                sae_sta_handle_tx_fail(sta, tx_fail_packet_id);
            }
            if (rx_len > 0) {
                sae_sta_handle_rx(sta, sta->work_buf, rx_len);
            }
        }
    }
}

void cyw43_sae_sta_timeout(cyw43_sae_sta_t *sta) {
    if (sta->state != SAE_STA_STATE_COMMITTED && sta->state != SAE_STA_STATE_CONFIRMED) {
        return;
    }
    if (sta->retrans < CYW43_SAE_MAX_RETRANS) {
        // The frame or its answer may have been lost, or the AP is still busy with an earlier
        // exchange with us: send it again.
        sta->retrans += 1;
        sae_sta_set_timer(sta, CYW43_SAE_RETRANS_MS);
        if (sae_sta_send(sta) != 0) {
            sae_sta_finish(sta, CYW43_SAE_RESULT_FAIL);
        }
    } else if (sta->state == SAE_STA_STATE_COMMITTED && sta->h2e && !sta->h2e_refused && !sta->heard_from_ap) {
        // hostapd without hash-to-element drops such a commit, without answering, while it holds
        // an earlier exchange with us.  Try hunting-and-pecking.  (Not if the AP sent anything,
        // such as frames of an earlier exchange: then it does hash-to-element, and an old commit
        // it sends again would be the wrong kind.)
        sta->h2e_refused = true;
        sta->h2e = false;
        sae_sta_new_exchange(sta);
    } else {
        sae_sta_finish(sta, sta->reached_confirmed ? CYW43_SAE_RESULT_BADAUTH : CYW43_SAE_RESULT_FAIL);
    }
}

bool cyw43_sae_sta_assoc_failed(cyw43_sae_sta_t *sta, const uint8_t *bssid, uint32_t status) {
    if (sta->state != SAE_STA_STATE_DONE || sta->h2e || sta->h2e_fallback_used
        || status != CYW43_SAE_STATUS_UNSPECIFIED_FAILURE || memcmp(bssid, sta->bssid, 6) != 0) {
        return false;
    }
    sta->h2e_fallback_used = true;
    sae_sta_set_no_h2e_ssid(sta, false);
    return true;
}

#endif // CYW43_ENABLE_SAE_HOST
