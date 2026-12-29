/*
 * This file is part of the cyw43-driver
 *
 * Copyright (C) 2019-2026 George Robotics Pty Ltd
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef CYW43_INCLUDED_CYW43_SAE_H
#define CYW43_INCLUDED_CYW43_SAE_H

// SAE (Simultaneous Authentication of Equals, IEEE Std 802.11-2020 12.4) for a WPA3 station,
// for chips whose firmware relies on the host to do the SAE exchange.  Only group 19 (NIST P-256)
// is supported, with the password element derived by hunting-and-pecking or hash-to-element.  The
// firmware does the 4-way handshake afterwards, using the PMK derived here.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "mbedtls/ecp.h"

#define CYW43_SAE_GROUP                 (19)
#define CYW43_SAE_PRIME_LEN             (32)
#define CYW43_SAE_MAX_PASSWORD_LEN      (128)
#define CYW43_SAE_KCK_LEN               (32)
#define CYW43_SAE_PMK_LEN               (32)
#define CYW43_SAE_PMKID_LEN             (16)

// Length of the SAE commit fields (group, scalar, element), not including any anti-clogging token.
#define CYW43_SAE_COMMIT_LEN            (2 + 3 * CYW43_SAE_PRIME_LEN)

// Length of the header of the Anti-Clogging Token Container element, which holds the token in a
// hash-to-element commit: element ID 255, length, element ID extension 93.
#define CYW43_SAE_TOKEN_CONTAINER_HDR_LEN (3)

// Length of the SAE confirm fields (send-confirm, confirm).
#define CYW43_SAE_CONFIRM_LEN           (2 + CYW43_SAE_KCK_LEN)

// IEEE 802.11 status codes used by SAE.
#define CYW43_SAE_STATUS_SUCCESS                    (0)
#define CYW43_SAE_STATUS_UNSPECIFIED_FAILURE        (1)
#define CYW43_SAE_STATUS_ANTI_CLOGGING_TOKEN_REQ    (76)
#define CYW43_SAE_STATUS_UNSUPP_FINITE_CYCLIC_GROUP (77)
#define CYW43_SAE_STATUS_SAE_HASH_TO_ELEMENT        (126) // in commits, when using hash-to-element

// A random number generator, with the same signature as mbedTLS uses.
typedef int (*cyw43_sae_rng_t)(void *ctx, unsigned char *buf, size_t len);

typedef struct _cyw43_sae_t {
    mbedtls_ecp_group grp;
    mbedtls_ecp_point pwe;
    mbedtls_ecp_point own_element;
    mbedtls_ecp_point peer_element;
    mbedtls_mpi rand;
    mbedtls_mpi own_scalar;
    mbedtls_mpi peer_scalar;
    cyw43_sae_rng_t f_rng;
    void *p_rng;
    bool h2e; // the password element was derived by hash-to-element
    uint16_t send_confirm;
    uint8_t kck[CYW43_SAE_KCK_LEN];
    uint8_t pmk[CYW43_SAE_PMK_LEN];
    uint8_t pmkid[CYW43_SAE_PMKID_LEN];
} cyw43_sae_t;

// Initialise the SAE state.  Returns 0 on success or a negative mbedTLS error code.
int cyw43_sae_init(cyw43_sae_t *sae, cyw43_sae_rng_t f_rng, void *p_rng);

// Free all resources and clear all secrets.
void cyw43_sae_deinit(cyw43_sae_t *sae);

// Derive the password element by hunting-and-pecking, from the two MAC addresses and the password.
// Returns 0 on success or a negative mbedTLS error code.
int cyw43_sae_derive_pwe(cyw43_sae_t *sae, const uint8_t *addr1, const uint8_t *addr2,
    const uint8_t *password, size_t password_len);

// Derive the password element by hash-to-element (12.4.4.2.3), from the two MAC addresses, the
// SSID, the password and an optional password identifier (identifier_len 0 for none).  Commits then
// use status CYW43_SAE_STATUS_SAE_HASH_TO_ELEMENT.  Returns 0 on success or a negative mbedTLS
// error code.
int cyw43_sae_derive_pwe_h2e(cyw43_sae_t *sae, const uint8_t *addr1, const uint8_t *addr2,
    const uint8_t *ssid, size_t ssid_len, const uint8_t *password, size_t password_len,
    const uint8_t *identifier, size_t identifier_len);

// Pick random rand and mask values and compute our commit scalar and element.
// Returns 0 on success or a negative mbedTLS error code.
int cyw43_sae_generate_commit(cyw43_sae_t *sae);

// As cyw43_sae_generate_commit, but with the given rand and mask values (CYW43_SAE_PRIME_LEN bytes
// each, big endian).  For testing against known vectors.
int cyw43_sae_set_commit(cyw43_sae_t *sae, const uint8_t *rand, const uint8_t *mask);

// Write our commit fields to buf: group, scalar and element, with the anti-clogging token if
// token_len > 0.  The token goes straight after the group for hunting-and-pecking, and at the end
// in an Anti-Clogging Token Container element for hash-to-element.  buf must have room for
// CYW43_SAE_COMMIT_LEN + CYW43_SAE_TOKEN_CONTAINER_HDR_LEN + token_len bytes, and token_len must be
// at most 254.  Returns the number of bytes written, or 0 on error.
size_t cyw43_sae_write_commit(cyw43_sae_t *sae, uint8_t *buf, const uint8_t *token, size_t token_len);

// Check the peer's commit fields (group, scalar, element; anything after them is ignored) and, if
// they're valid, derive the KCK, PMK and PMKID.  Returns an IEEE 802.11 status code, CYW43_SAE_STATUS_SUCCESS if all is well.
int cyw43_sae_process_commit(cyw43_sae_t *sae, const uint8_t *buf, size_t len);

// Write our confirm fields to buf, which must have room for CYW43_SAE_CONFIRM_LEN bytes.  Must be
// called after a successful cyw43_sae_process_commit.  Returns the number of bytes written, or 0
// on error.
size_t cyw43_sae_write_confirm(cyw43_sae_t *sae, uint8_t *buf);

// Check the peer's confirm fields.  Returns an IEEE 802.11 status code, CYW43_SAE_STATUS_SUCCESS
// if the peer used the same password.
int cyw43_sae_check_confirm(cyw43_sae_t *sae, const uint8_t *buf, size_t len);

/******************************************************************************/
// Station state machine
//
// The firmware asks for SAE with a WLC_E_EXT_AUTH_REQ event, passes the AP's authentication frames
// up with WLC_E_EXT_AUTH_FRAME_RX, and reports on frames sent with WLC_E_MGMT_FRAME_TXSTATUS.
// cyw43_sae_sta_event() takes these events at poll time: it only copies what it needs and returns
// true when there's work to do.  The port must then call cyw43_sae_sta_process() from a context
// where it can do slow work and allocate memory (for mbedTLS), which does the maths and sends
// frames through the send_auth callback.  When the exchange is over it calls the finish callback.
//
// The password element is derived by hash-to-element unless the AP's beacon says it doesn't support
// it, or an AP with the same SSID refused it before.  The firmware tells every AP that we support
// hash-to-element, so an AP that does too may take hunting-and-pecking as a downgrade.  If the AP
// refuses a hash-to-element commit, the station tries hunting-and-pecking straight away.
//
// The AP may not answer at all, for example while it still holds an earlier exchange with us, and
// the firmware doesn't time out.  So the station asks for a timer through the set_timer callback,
// resends its last frame when cyw43_sae_sta_timeout() is called, and gives up after a few tries.

// Firmware event numbers.
#define CYW43_SAE_EV_EXT_AUTH_REQ           (187)
#define CYW43_SAE_EV_EXT_AUTH_FRAME_RX      (188)
#define CYW43_SAE_EV_MGMT_FRAME_TXSTATUS    (189)

// The firmware passes up the target AP's beacon or probe response with this event (WLC_E_PROBRESP_MSG)
// just before WLC_E_EXT_AUTH_REQ.  It says whether the AP supports hash-to-element.
#define CYW43_SAE_EV_PROBRESP_MSG           (71)

// Authentication algorithm number for SAE.
#define CYW43_SAE_AUTH_ALG                  (3)

// Length of the authentication frame header: algorithm, transaction sequence and status.
#define CYW43_SAE_AUTH_HDR_LEN              (6)

// Largest anti-clogging token accepted from the AP.
#define CYW43_SAE_MAX_TOKEN_LEN             (64)

// Largest authentication frame body to send or receive.
#define CYW43_SAE_MAX_FRAME_LEN             (CYW43_SAE_AUTH_HDR_LEN + CYW43_SAE_COMMIT_LEN + CYW43_SAE_TOKEN_CONTAINER_HDR_LEN + CYW43_SAE_MAX_TOKEN_LEN)

// Give up after this many exchanges for one join; the firmware starts a new one if the previous
// one didn't finish.
#define CYW43_SAE_MAX_ATTEMPTS              (3)

// Resend a frame that wasn't acknowledged at most this many times.
#define CYW43_SAE_MAX_RESEND                (3)

// When the AP doesn't answer, resend our last frame after this long, at most this many times.  The
// CYW43439 AP goes on with an exchange that failed for about 6 seconds, and ignores new commits
// meanwhile.
#define CYW43_SAE_RETRANS_MS                (1000)
#define CYW43_SAE_MAX_RETRANS               (7)

// Accept at most this many anti-clogging token requests in one exchange.
#define CYW43_SAE_MAX_TOKEN_REQ             (3)

// Number of received frames that can wait to be processed.  The AP sends its confirm straight after
// its commit, so this must be at least 2.
#define CYW43_SAE_RX_QUEUE_LEN              (2)

// Results passed to the finish callback.
#define CYW43_SAE_RESULT_SUCCESS            (0) // PMK and PMKID are valid
#define CYW43_SAE_RESULT_FAIL               (1) // AP refused or didn't answer, or the exchange went wrong
#define CYW43_SAE_RESULT_BADAUTH            (2) // the AP rejected our confirm, so the password is wrong

typedef struct _cyw43_sae_sta_t cyw43_sae_sta_t;

typedef struct _cyw43_sae_sta_callbacks_t {
    // Send an authentication frame body (algorithm, sequence, status, SAE fields) to the AP.
    // Returns 0 on success.
    int (*send_auth)(void *ctx, const uint8_t *bssid, uint32_t packet_id, const uint8_t *body, size_t len);
    // The exchange finished with the given CYW43_SAE_RESULT_xxx.  pmk and pmkid are only valid on
    // success, and only for the duration of the call.
    void (*finish)(void *ctx, int result, const uint8_t *bssid, size_t ssid_len, const uint8_t *ssid,
        const uint8_t *pmk, const uint8_t *pmkid);
    // Call cyw43_sae_sta_timeout() after ms milliseconds, instead of any earlier request.  ms is 0
    // to cancel.  May be NULL, and then frames are never resent when the AP doesn't answer.
    void (*set_timer)(void *ctx, uint32_t ms);
} cyw43_sae_sta_callbacks_t;

struct _cyw43_sae_sta_t {
    const cyw43_sae_sta_callbacks_t *cb;
    void *cb_ctx;
    cyw43_sae_rng_t f_rng;
    void *p_rng;

    // Set by cyw43_sae_sta_event, cleared by cyw43_sae_sta_process.
    volatile uint8_t pending;
    uint8_t beacon_bssid[6]; // the AP whose beacon came last, and whether it supports H2E
    bool beacon_h2e;
    uint8_t req_bssid[6];
    uint8_t req_ssid_len;
    uint8_t req_ssid[32];
    bool req_h2e;
    // An SSID whose APs refused hash-to-element.
    uint8_t no_h2e_ssid_len; // 0 if none
    uint8_t no_h2e_ssid[32];
    bool h2e_fallback_used;
    uint8_t rx_head;
    uint8_t rx_count;
    uint16_t rx_len[CYW43_SAE_RX_QUEUE_LEN];
    uint8_t rx_buf[CYW43_SAE_RX_QUEUE_LEN][CYW43_SAE_MAX_FRAME_LEN];
    uint32_t tx_fail_packet_id;

    // Only used by cyw43_sae_sta_process and the start/stop functions.
    uint8_t state;
    uint8_t attempts;
    uint8_t resends;
    uint8_t retrans;
    uint8_t token_reqs;
    uint8_t reached_confirmed;
    uint8_t own_addr[6];
    uint8_t bssid[6];
    uint8_t ssid_len;
    uint8_t ssid[32];
    bool h2e;
    bool h2e_refused; // the AP refused, or didn't answer, our H2E commit for this request
    bool heard_from_ap; // the AP sent something during this exchange
    uint8_t password_len;
    uint8_t password[CYW43_SAE_MAX_PASSWORD_LEN];
    uint32_t packet_id;
    uint16_t tx_len;
    uint8_t tx_buf[CYW43_SAE_MAX_FRAME_LEN];
    uint8_t token_len;
    uint8_t token[CYW43_SAE_MAX_TOKEN_LEN];
    uint8_t work_buf[CYW43_SAE_MAX_FRAME_LEN];
    bool sae_active;
    cyw43_sae_t sae;
};

// Set up the station state.  Call once, before anything else.
void cyw43_sae_sta_init(cyw43_sae_sta_t *sta, const cyw43_sae_sta_callbacks_t *cb, void *cb_ctx,
    cyw43_sae_rng_t f_rng, void *p_rng);

// Get ready for a join to an SAE network: from now on, the firmware's requests for SAE are answered
// using this password.  own_addr is our MAC address.  Returns 0, or -1 if the password is too long.
int cyw43_sae_sta_start(cyw43_sae_sta_t *sta, const uint8_t *own_addr, const uint8_t *password, size_t password_len);

// Stop answering requests for SAE, and free all resources and clear all secrets.
void cyw43_sae_sta_stop(cyw43_sae_sta_t *sta);

// Take a firmware event.  data/len is the event payload, status the event status.  Returns true if
// cyw43_sae_sta_process should be called.  Must be called with the driver lock held, as must any
// code that reads the pending state.
bool cyw43_sae_sta_event(cyw43_sae_sta_t *sta, uint32_t event_type, uint32_t status, const uint8_t *data, size_t len);

// Do any pending work.  Must not be called with the driver lock held: this takes the lock (with
// CYW43_THREAD_ENTER) only to collect the pending work.
void cyw43_sae_sta_process(cyw43_sae_sta_t *sta);

// The timer asked for through the set_timer callback has expired.  Call from the same context as
// cyw43_sae_sta_process, after it.
void cyw43_sae_sta_timeout(cyw43_sae_sta_t *sta);

// The firmware failed to associate with bssid, with IEEE 802.11 status code status, after SAE.
// Returns true if the join should be tried again because the AP probably wants hash-to-element: the
// firmware says the station supports it, and an AP that does too takes a hunting-and-pecking
// exchange as a downgrade and refuses the association with "unspecified failure".  This can happen
// when another AP with this SSID refused hash-to-element before.  The SSID then uses
// hash-to-element again.  Returns true at most once per cyw43_sae_sta_start.  Must be
// called with the driver lock held.
bool cyw43_sae_sta_assoc_failed(cyw43_sae_sta_t *sta, const uint8_t *bssid, uint32_t status);

#endif // CYW43_INCLUDED_CYW43_SAE_H
