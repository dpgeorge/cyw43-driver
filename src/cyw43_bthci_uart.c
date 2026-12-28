/*
 * This file is part of the cyw43-driver
 *
 * Copyright (C) 2019-2026 George Robotics Pty Ltd
 *
 * SPDX-License-Identifier: MIT
 */

// CYW43 Bluetooth HCI-over-UART low-level driver.

#include <assert.h>

#include "cyw43.h"

#if CYW43_ENABLE_BLUETOOTH_OVER_UART

// This firmware file defines btfw_data and btfw_len.
#include CYW43_BT_FIRMWARE_INCLUDE_FILE

#define HCI_CMD_HEADER_LEN (4)
#define HCI_RESP_HEADER_LEN (6)
#define HCI_PAYLOAD_LEN_MAX (256)

#ifndef CYW43_BT_UART_BAUDRATE_STARTUP
#define CYW43_BT_UART_BAUDRATE_STARTUP (115200)
#endif

// Whether the BT controller detects the host's baud rate from the first HCI_Reset
// ("autobaud").  The CYW55500 ROM starts in this mode when its CTS (the host's RTS) is
// low as BT_REG_ON goes high, which hardware flow control takes care of.  In this mode
// the ROM does not accept the Update_Baudrate (0xfc18) command, so if
// CYW43_BT_UART_BAUDRATE_DOWNLOAD_FIRMWARE is defined, the host just switches to that
// rate before powering on the controller.  921600 is known to work on the CYW55500.
#ifndef CYW43_BT_UART_AUTOBAUD
#define CYW43_BT_UART_AUTOBAUD (CYW43_CHIP_55500)
#endif

// Minimum time that BT_REG_ON must be low before powering on the controller.
#ifndef CYW43_BT_REG_ON_OFF_MS
#if CYW43_CHIP_55500
// Lets the BT buck regulator discharge (value from Zephyr's Infineon driver).
#define CYW43_BT_REG_ON_OFF_MS (300)
#else
#define CYW43_BT_REG_ON_OFF_MS (100)
#endif
#endif

// Time to wait after Launch_RAM, for the patch firmware to raise CTS, before waiting for it to
// lower CTS when it's ready.  The CYW55500 raises CTS within 0.1ms and lowers it about 183ms
// after Launch_RAM.
#ifndef CYW43_BT_PATCH_LAUNCH_DELAY_MS
#define CYW43_BT_PATCH_LAUNCH_DELAY_MS (10)
#endif

// Number of times to try the first HCI_Reset.
#define CYW43_BT_HCI_RESET_ATTEMPTS (3)

#ifdef CYW43_PIN_BT_DEV_WAKE
#define CYW43_BT_SLEEP_TIMEOUT_MS (500)
static uint32_t cyw43_bluetooth_sleep_ticks;
#endif

// Whether this driver has set BT_REG_ON low, and the time that it did.
static bool cyw43_bluetooth_reg_on_is_low;
static uint32_t cyw43_bluetooth_reg_on_low_ticks;

#define CYW43_BT_WAIT_CTS_LOW_TIMEOUT_US (200000)

// Time to wait for the controller to become ready after BT_REG_ON goes high.
#if CYW43_CHIP_55500
// The datasheet gives about 65ms.
#define CYW43_BT_POWER_ON_CTS_TIMEOUT_US (CYW43_BT_WAIT_CTS_LOW_TIMEOUT_US)
#else
#define CYW43_BT_POWER_ON_CTS_TIMEOUT_US (100000)
#endif

// Infineon's AIROC HCI firmware download app note allows 200ms for the
// response to each Write_RAM and Launch_RAM command.
#ifndef CYW43_BT_UART_READCHAR_BLOCKING_TIMEOUT_US
#define CYW43_BT_UART_READCHAR_BLOCKING_TIMEOUT_US (200000)
#endif

// Whether the Update_Baudrate (0xfc18) command is used.
#if (defined(CYW43_BT_UART_BAUDRATE_DOWNLOAD_FIRMWARE) && !CYW43_BT_UART_AUTOBAUD) || defined(CYW43_BT_UART_BAUDRATE_ACTIVE_USE)
#define CYW43_BT_USE_SET_BAUDRATE (1)
#else
#define CYW43_BT_USE_SET_BAUDRATE (0)
#endif

#if CYW43_BT_USE_SET_BAUDRATE

static inline void cyw43_bluetooth_put_le16(uint8_t *buf, uint16_t val) {
    buf[0] = val;
    buf[1] = val >> 8;
}

static inline void cyw43_bluetooth_put_le32(uint8_t *buf, uint32_t val) {
    buf[0] = val;
    buf[1] = val >> 8;
    buf[2] = val >> 16;
    buf[3] = val >> 24;
}

#endif

static void cyw43_bluetooth_reg_on_low(void) {
    cyw43_hal_pin_low(CYW43_PIN_BT_REG_ON);
    cyw43_bluetooth_reg_on_low_ticks = cyw43_hal_ticks_ms();
    cyw43_bluetooth_reg_on_is_low = true;
}

// Set BT_REG_ON high, first waiting for it to have been low for long enough.
static void cyw43_bluetooth_reg_on_high(void) {
    uint32_t low_ms = cyw43_hal_ticks_ms() - cyw43_bluetooth_reg_on_low_ticks;
    if (low_ms < CYW43_BT_REG_ON_OFF_MS) {
        cyw43_delay_ms(CYW43_BT_REG_ON_OFF_MS - low_ms);
    }
    cyw43_hal_pin_high(CYW43_PIN_BT_REG_ON);
    cyw43_bluetooth_reg_on_is_low = false;
}

static void cyw43_bluetooth_wait_cts_low(uint32_t timeout_us) {
    uint32_t start_us = cyw43_hal_ticks_us();
    while (cyw43_hal_pin_read(CYW43_PIN_BT_CTS) != 0) {
        if (cyw43_hal_ticks_us() - start_us > timeout_us) {
            // Timeout.
            break;
        }
        cyw43_delay_ms(1);
    }
}

#if !defined(cyw43_hal_uart_readchar_blocking)
static int cyw43_hal_uart_readchar_blocking(void) {
    uint32_t start_us = cyw43_hal_ticks_us();
    int c;
    while ((c = cyw43_hal_uart_readchar()) == -1) {
        if (cyw43_hal_ticks_us() - start_us > CYW43_BT_UART_READCHAR_BLOCKING_TIMEOUT_US) {
            // Timeout.
            return -CYW43_ETIMEDOUT;
        }
        CYW43_HAL_UART_READCHAR_BLOCKING_WAIT;
    }
    return c;
}
#endif

static int cyw43_bluetooth_hci_cmd_raw(uint8_t *cmd_buf, size_t param_len, const uint8_t *param_buf) {
    assert(param_len <= HCI_PAYLOAD_LEN_MAX);

    // Construct the full HCI packet, with command header and parameters.
    #if defined(cyw43_hal_uart_static_cmd_buf)
    uint8_t *buf = cyw43_hal_uart_static_cmd_buf;
    #else
    uint8_t buf[HCI_CMD_HEADER_LEN + HCI_PAYLOAD_LEN_MAX];
    #endif
    memcpy(buf, cmd_buf, HCI_CMD_HEADER_LEN);
    memcpy(buf + HCI_CMD_HEADER_LEN, param_buf, param_len);

    // Send the HCI command to the BT controller.
    cyw43_hal_uart_write((void *)buf, HCI_CMD_HEADER_LEN + param_len);

    // Read in the response header from the BT controller.
    for (size_t i = 0; i < HCI_RESP_HEADER_LEN; ++i) {
        int c = cyw43_hal_uart_readchar_blocking();
        #if CYW43_BT_UART_AUTOBAUD
        if (i == 0 && c == 0xff) {
            // At 1.5Mbaud and above, a spurious character comes before the first response.
            c = cyw43_hal_uart_readchar_blocking();
        }
        #endif
        if (c < 0) {
            return -CYW43_ETIMEDOUT;
        }
        buf[i] = c;
    }

    // Expect a command complete event (event 0x0e).
    if (buf[0] != 0x04 || buf[1] != 0x0e) {
        CYW43_WARN("cyw43_bluetooth_hci_cmd_raw: unknown response: %02x %02x %02x %02x\n", buf[0], buf[1], buf[2], buf[3]);
        return -CYW43_EIO;
    }

    // Read in the response payload from the BT controller.
    size_t sz = buf[2] - 3;
    for (size_t i = 0; i < sz; ++i) {
        int c = cyw43_hal_uart_readchar_blocking();
        if (c < 0) {
            return -CYW43_ETIMEDOUT;
        }
        // Store the first few bytes in the input command buffer, for the caller to retrieve.
        if (i < HCI_CMD_HEADER_LEN) {
            cmd_buf[i] = c;
        }
    }

    return sz;
}

static int cyw43_bluetooth_hci_cmd(int ogf, int ocf, size_t param_len, const uint8_t *param_buf) {
    uint8_t cmd_buf[4];
    cmd_buf[0] = 0x01;
    cmd_buf[1] = ocf;
    cmd_buf[2] = ogf << 2 | ocf >> 8;
    cmd_buf[3] = param_len;
    return cyw43_bluetooth_hci_cmd_raw(cmd_buf, param_len, param_buf);
}

// Send HCI_Reset, retrying if there is no valid response.  Under autobaud the first
// reset is what the controller measures the baud rate from, and it may be lost.
// Returns 0 on success.
static int cyw43_bluetooth_hci_reset(int attempts) {
    for (int i = 0; i < attempts; ++i) {
        uint8_t cmd_buf[4] = { 0x01, 0x03, 0x0c, 0x00 };
        int ret = cyw43_bluetooth_hci_cmd_raw(cmd_buf, 0, NULL);
        if (ret >= 1 && cmd_buf[0] == 0) {
            return 0;
        }
        // Discard anything left over from the failed attempt.
        for (int n = 0; n < 256 && cyw43_hal_uart_readchar() >= 0; ++n) {
        }
    }
    CYW43_WARN("cyw43_bluetooth_hci_reset: no response\n");
    return -CYW43_EIO;
}

#if CYW43_BT_USE_SET_BAUDRATE
static int cyw43_bluetooth_hci_set_baudrate(uint32_t baudrate) {
    uint8_t param_buf[6];
    cyw43_bluetooth_put_le16(param_buf, 0);
    cyw43_bluetooth_put_le32(param_buf + 2, baudrate);
    return cyw43_bluetooth_hci_cmd(0x3f, 0x18, sizeof(param_buf), param_buf);
}
#endif

static int cyw43_bluetooth_download_firmware(const uint8_t *firmware, size_t firmware_len) {
    cyw43_bluetooth_hci_cmd(0x3f, 0x2e, 0, NULL);

    const uint8_t *firmware_max = firmware + firmware_len;
    bool last_packet = false;
    while (!last_packet && firmware < firmware_max) {
        // Validate firmware packet.
        if (firmware[1] != 0xfc) {
            CYW43_WARN("cyw43_bluetooth_download_firmware: unexpected packet %02x\n", firmware[1]);
            return -CYW43_EIO;
        }

        // Construct HCI header.
        uint8_t cmd_buf[4];
        memcpy(cmd_buf + 1, firmware, 3);
        firmware += 3;
        cmd_buf[0] = 1;
        last_packet = cmd_buf[1] == 0x4e;
        uint8_t len = cmd_buf[3];

        // Send out firmware packet.
        int ret = cyw43_bluetooth_hci_cmd_raw(cmd_buf, len, firmware);
        if (ret < 1 || cmd_buf[0] != 0) {
            CYW43_WARN("cyw43_bluetooth_download_firmware: unexpected response %02x\n", cmd_buf[0]);
            return -CYW43_EIO;
        }

        // Advance to the next firmware packet.
        firmware += len;
    }

    #ifdef CYW43_PIN_RFSW_SELECT
    // RF switch must select high path during BT patch boot.
    cyw43_hal_pin_config(CYW43_PIN_RFSW_SELECT, CYW43_HAL_PIN_MODE_INPUT, CYW43_HAL_PIN_PULL_UP, 0);
    #endif

    // Delay for a little to let the patch firmware reset and pull CTS high,
    // and then wait for it to finish booting, waiting for CTS to go low.
    cyw43_delay_ms(CYW43_BT_PATCH_LAUNCH_DELAY_MS);
    cyw43_bluetooth_wait_cts_low(400000);

    #ifdef CYW43_PIN_RFSW_SELECT
    // Select chip antenna (could also select external).
    cyw43_hal_pin_config(CYW43_PIN_RFSW_SELECT, CYW43_HAL_PIN_MODE_INPUT, CYW43_HAL_PIN_PULL_DOWN, 0);
    #endif

    return 0;
}

int cyw43_bluetooth_controller_init(void) {
    // Configure the BT control pins.
    cyw43_hal_pin_config(CYW43_PIN_BT_REG_ON, CYW43_HAL_PIN_MODE_OUTPUT, CYW43_HAL_PIN_PULL_NONE, 0);
    if (!cyw43_bluetooth_reg_on_is_low) {
        cyw43_bluetooth_reg_on_low();
    }
    #ifdef CYW43_PIN_BT_HOST_WAKE
    cyw43_hal_pin_config(CYW43_PIN_BT_HOST_WAKE, CYW43_HAL_PIN_MODE_INPUT, CYW43_HAL_PIN_PULL_NONE, 0);
    #endif
    #ifdef CYW43_PIN_BT_DEV_WAKE
    cyw43_hal_pin_config(CYW43_PIN_BT_DEV_WAKE, CYW43_HAL_PIN_MODE_OUTPUT, CYW43_HAL_PIN_PULL_NONE, 0);
    cyw43_hal_pin_low(CYW43_PIN_BT_DEV_WAKE);
    #endif

    #ifdef CYW43_PIN_RFSW_VDD
    // TODO don't select antenna if wifi is enabled
    cyw43_hal_pin_config(CYW43_PIN_RFSW_VDD, CYW43_HAL_PIN_MODE_OUTPUT, CYW43_HAL_PIN_PULL_NONE, 0); // RF-switch power
    cyw43_hal_pin_high(CYW43_PIN_RFSW_VDD); // Turn the RF-switch on
    #endif

    // Turn on the BT controller.
    #if CYW43_BT_UART_AUTOBAUD && defined(CYW43_BT_UART_BAUDRATE_DOWNLOAD_FIRMWARE)
    // The controller will match whatever rate the first HCI_Reset is sent at.
    cyw43_hal_uart_set_baudrate(CYW43_BT_UART_BAUDRATE_DOWNLOAD_FIRMWARE);
    #else
    cyw43_hal_uart_set_baudrate(CYW43_BT_UART_BAUDRATE_STARTUP);
    #endif
    cyw43_bluetooth_reg_on_high();
    cyw43_bluetooth_wait_cts_low(CYW43_BT_POWER_ON_CTS_TIMEOUT_US);

    // Reset.
    if (cyw43_bluetooth_hci_reset(CYW43_BT_HCI_RESET_ATTEMPTS) != 0) {
        #if CYW43_BT_UART_AUTOBAUD
        // Nothing else can work if the controller didn't lock on to the baud rate.
        cyw43_bluetooth_reg_on_low();
        return -CYW43_EIO;
        #endif
    }

    #if defined(CYW43_BT_UART_BAUDRATE_DOWNLOAD_FIRMWARE) && !CYW43_BT_UART_AUTOBAUD
    // Change baudrate to download firmware.
    cyw43_bluetooth_hci_set_baudrate(CYW43_BT_UART_BAUDRATE_DOWNLOAD_FIRMWARE);
    cyw43_hal_uart_set_baudrate(CYW43_BT_UART_BAUDRATE_DOWNLOAD_FIRMWARE);
    #endif

    // Download the BT patch firmware.
    int ret = cyw43_bluetooth_download_firmware(btfw_data, btfw_len);
    #if CYW43_BT_UART_AUTOBAUD
    if (ret != 0) {
        cyw43_bluetooth_reg_on_low();
        return ret;
    }
    #else
    (void)ret;
    #endif

    #ifdef CYW43_BT_UART_BAUDRATE_DOWNLOAD_FIRMWARE
    // Change UART baudrate back to default after patch firmware boots.
    // (With autobaud this is also needed: the patch firmware starts at the default rate.)
    cyw43_hal_uart_set_baudrate(CYW43_BT_UART_BAUDRATE_STARTUP);
    #endif

    #ifdef CYW43_BT_UART_BAUDRATE_ACTIVE_USE
    // Change baudrate to increase speed for main use.
    cyw43_bluetooth_hci_set_baudrate(CYW43_BT_UART_BAUDRATE_ACTIVE_USE);
    cyw43_hal_uart_set_baudrate(CYW43_BT_UART_BAUDRATE_ACTIVE_USE);
    #endif

    // Reset.
    cyw43_bluetooth_hci_cmd(0x03, 0x0003, 0, NULL);

    #if !CYW43_USE_OTP_BDADDR
    // Set BD_ADDR (sent as little endian).
    uint8_t bdaddr[6];
    uint8_t bdaddr_le[6];
    cyw43_hal_get_mac(CYW43_HAL_MAC_BDADDR, bdaddr);
    bdaddr_le[0] = bdaddr[5];
    bdaddr_le[1] = bdaddr[4];
    bdaddr_le[2] = bdaddr[3];
    bdaddr_le[3] = bdaddr[2];
    bdaddr_le[4] = bdaddr[1];
    bdaddr_le[5] = bdaddr[0];
    cyw43_bluetooth_hci_cmd(0x3f, 0x0001, sizeof(bdaddr_le), bdaddr_le);
    #endif

    // Configure sleep mode.
    cyw43_bluetooth_hci_cmd(0x3f, 0x27, 12, (const uint8_t *)"\x01\x02\x02\x00\x00\x00\x01\x00\x00\x00\x00\x00");

    // HCI_Write_LE_Host_Support.
    cyw43_bluetooth_hci_cmd(3, 109, 2, (const uint8_t *)"\x01\x00");

    #ifdef CYW43_PIN_BT_DEV_WAKE
    // Let the BT device sleep.
    cyw43_hal_pin_high(CYW43_PIN_BT_DEV_WAKE);
    #endif

    return 0;
}

int cyw43_bluetooth_controller_deinit(void) {
    cyw43_bluetooth_reg_on_low();
    return 0;
}

int cyw43_bluetooth_controller_sleep_maybe(void) {
    #ifdef CYW43_PIN_BT_DEV_WAKE
    if (cyw43_hal_pin_read(CYW43_PIN_BT_DEV_WAKE) == 0) {
        if (cyw43_hal_ticks_ms() - cyw43_bluetooth_sleep_ticks > CYW43_BT_SLEEP_TIMEOUT_MS) {
            cyw43_hal_pin_high(CYW43_PIN_BT_DEV_WAKE); // let sleep
        }
    }
    #endif
    return 0;
}

bool cyw43_bluetooth_controller_woken(void) {
    #ifdef CYW43_PIN_BT_HOST_WAKE
    return !!cyw43_hal_pin_read(CYW43_PIN_BT_HOST_WAKE);
    #else
    return true;
    #endif
}

int cyw43_bluetooth_controller_wakeup(void) {
    #ifdef CYW43_PIN_BT_DEV_WAKE
    cyw43_bluetooth_sleep_ticks = cyw43_hal_ticks_ms();
    if (cyw43_hal_pin_read(CYW43_PIN_BT_DEV_WAKE) != 0) {
        cyw43_hal_pin_low(CYW43_PIN_BT_DEV_WAKE); // wake up
        // Use delay_us rather than delay_ms to prevent running the scheduler (which
        // might result in more BLE operations).
        cyw43_delay_us(5000); // can't go lower than this
    }
    #endif

    return 0;
}

#endif // CYW43_ENABLE_BLUETOOTH_OVER_UART
