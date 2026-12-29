/*
 * This file is part of the cyw43-driver
 *
 * Copyright (C) 2019-2026 George Robotics Pty Ltd
 *
 * SPDX-License-Identifier: MIT
 */

/**
 * \internal
 * \file
*/

// Import port-specific configuration file.
#ifdef CYW43_CONFIG_FILE
#include CYW43_CONFIG_FILE
#else
#include <cyw43_configport.h>
#endif

// Bus configuration.

#ifndef CYW43_USE_SPI
#define CYW43_USE_SPI (0)
#endif

#ifndef CYW43_CLEAR_SDIO_INT
#define CYW43_CLEAR_SDIO_INT (0)
#endif

// Number of bytes to align read/write data size for SDIO CMD53 in byte-mode.
#ifndef CYW43_SDIO_CMD53_BYTE_MODE_DATA_ALIGN
#define CYW43_SDIO_CMD53_BYTE_MODE_DATA_ALIGN (4)
#endif

// SDIO block size for WLAN data (function 2).  CMD53 transfers longer than 512 bytes use block
// mode, padded to a whole number of blocks.  Bigger blocks mean fewer gaps between blocks on
// the bus and less work per block for the host.  Must be a power of 2 from 64 to 512.  Linux
// uses 256 for the CYW55500, and measured on a CYW55513 that's faster than 64 or 512.
#ifndef CYW43_SDIO_F2_BLOCK_SIZE
#if CYW43_CHIP_55500
#define CYW43_SDIO_F2_BLOCK_SIZE (256)
#else
#define CYW43_SDIO_F2_BLOCK_SIZE (64)
#endif
#endif

// Maximum number of data frames that cyw43_poll reads from the WLAN chip in one go, or 0 for no
// limit.  When it reaches the limit it leaves the rest in the chip, sets cyw43_t::rx_deferred,
// and leaves the WLAN interrupt disabled; the port must then call cyw43_poll again later.  This
// stops a flood of received frames from taking all the CPU time: without it, the application
// can't consume them, and they get dropped after the work of reading them has been done.
#ifndef CYW43_RX_BUDGET
#define CYW43_RX_BUDGET (0)
#endif

// The following pins can be defined, depending on the configuration:
// - CYW43_PIN_RFSW_VDD         - RF-switch power (active high)
// - CYW43_PIN_RFSW_SELECT      - RF-switch select
// - CYW43_PIN_WL_REG_ON        - WL power on (active high)
// - CYW43_PIN_WL_HOST_WAKE     - for SDIO or SPI transport
// - CYW43_PIN_WL_IRQ           - the gSPI IRQ line
// - CYW43_PIN_WL_SDIO_1        - for SDIO transport
// - CYW43_PIN_BT_REG_ON        - BT power on (active high)
// - CYW43_PIN_BT_HOST_WAKE     - for BT HCI UART transport
// - CYW43_PIN_BT_DEV_WAKE      - for BT HCI UART transport
// - CYW43_PIN_BT_CTS           - for BT HCI UART transport, used to wait for CTS to go low

// Firmware configuration.

// Whether Bluetooth support is enabled.
// This option uses the WiFi SPI/SDIO interface as the Bluetooth transport.
#ifndef CYW43_ENABLE_BLUETOOTH
#define CYW43_ENABLE_BLUETOOTH (0)
#endif

// Whether Bluetooth support is enabled.
// This option uses a UART as the Bluetooth transport.
#ifndef CYW43_ENABLE_BLUETOOTH_OVER_UART
#define CYW43_ENABLE_BLUETOOTH_OVER_UART (0)
#endif

// Chip selection.
// Set CYW43_CHIP_55500 to 1 to build for a CYW55500-family chip (eg CYW55513 in the
// Murata Type 2FY).  These chips are SDIO-only and boot through a secure ROM bootloader.
// The default (0) builds for the CYW4343x/CYW43439 family.
#ifndef CYW43_CHIP_55500
#define CYW43_CHIP_55500 (0)
#endif

#if CYW43_CHIP_55500
#if CYW43_USE_SPI
#error "CYW43_CHIP_55500 requires the SDIO bus"
#endif
#if CYW43_ENABLE_BLUETOOTH
#error "CYW43_CHIP_55500 supports Bluetooth only over UART"
#endif
#endif

// This include should define:
// - a cyw43_chipset_firmware_blob[] variable,
// - a cyw43_chipset_clm_blob[] variable.
// For CYW43_CHIP_55500 the firmware must be a TRX image (eg a .trxcse file).
#ifndef CYW43_CHIPSET_FIRMWARE_INCLUDE_FILE
#if CYW43_CHIP_55500
#define CYW43_CHIPSET_FIRMWARE_INCLUDE_FILE "firmware/w55500A1_sdio_2fy_28_10_591_6_combined.h"
#elif CYW43_ENABLE_BLUETOOTH
#define CYW43_CHIPSET_FIRMWARE_INCLUDE_FILE "firmware/wb43439A0_7_95_49_00_combined.h"
#else
#define CYW43_CHIPSET_FIRMWARE_INCLUDE_FILE "firmware/w43439A0_7_95_49_00_combined.h"
#endif
#endif

// This include should define a wifi_nvram_4343[] variable.
#ifndef CYW43_WIFI_NVRAM_INCLUDE_FILE
#if CYW43_CHIP_55500
#define CYW43_WIFI_NVRAM_INCLUDE_FILE "firmware/wifi_nvram_2fy.h"
#else
#define CYW43_WIFI_NVRAM_INCLUDE_FILE "firmware/wifi_nvram_43439.h"
#endif
#endif

// This should be defined by the port if needed, to override the default
// alignment, or add more attributes, for the firmware and NVRAM resources.
#ifndef CYW43_RESOURCE_ATTRIBUTE
#define CYW43_RESOURCE_ATTRIBUTE __attribute__((aligned(4)))
#endif

// Whether the download of resources should be verified.
#ifndef CYW43_RESOURCE_VERIFY_DOWNLOAD
#define CYW43_RESOURCE_VERIFY_DOWNLOAD (0)
#endif

// Timing and timeout configuration.

#ifndef CYW43_IOCTL_TIMEOUT_US
#define CYW43_IOCTL_TIMEOUT_US (500000)
#endif

#ifndef CYW43_SLEEP_MAX
#define CYW43_SLEEP_MAX (50)
#endif

// Time to hold WL_REG_ON low to reset the chip before powering it on.
#ifndef CYW43_WL_REG_ON_OFF_MS
#define CYW43_WL_REG_ON_OFF_MS (20)
#endif

// Time to wait after raising WL_REG_ON before accessing the bus.
// The CYW55500 datasheet requires at least 78ms before SDIO access.
#ifndef CYW43_WL_REG_ON_STARTUP_MS
#if CYW43_CHIP_55500
#define CYW43_WL_REG_ON_STARTUP_MS (100)
#else
#define CYW43_WL_REG_ON_STARTUP_MS (50)
#endif
#endif

// Maximum time to wait for the CYW55500 ROM bootloader to validate the firmware.
// Linux allows 1000ms and had to raise it once already as the firmware grew.
#ifndef CYW43_BLHS_VALIDATION_TIMEOUT_MS
#define CYW43_BLHS_VALIDATION_TIMEOUT_MS (2000)
#endif

// Value cyw43_init gives to cyw43_t::trace_flags. Set it to a combination of
// the \ref CYW43_TRACE_ flags to have tracing on from startup; application code
// can still write to trace_flags directly afterwards.
#ifndef CYW43_DEFAULT_TRACE_FLAGS
#define CYW43_DEFAULT_TRACE_FLAGS (0)
#endif

// Called while waiting for an incoming character on the BT HCI UART.
#ifndef CYW43_HAL_UART_READCHAR_BLOCKING_WAIT
#define CYW43_HAL_UART_READCHAR_BLOCKING_WAIT cyw43_delay_us(10)
#endif

// Miscellaneous configuration.

// Maximum number of received packets to hold while waiting to be allowed to send.
// These are pbufs allocated from the PBUF_POOL.
#ifndef CYW43_RX_DEFER_MAX
#define CYW43_RX_DEFER_MAX (8)
#endif

// No other options right now for TCP/IP stack.
#ifndef CYW43_LWIP
#define CYW43_LWIP (1)
#endif

// Whether `cyw43_send_ethernet()` supports passing in an lwIP pbuf.
#ifndef CYW43_ETH_SUPPORT_PBUF
#define CYW43_ETH_SUPPORT_PBUF (CYW43_LWIP)
#endif

#ifndef CYW43_NETUTILS
#define CYW43_NETUTILS (0)
#endif

// Whether the host runs the WPA3 SAE exchange, for chips whose firmware can't (those with "sae_ext"
// but not "sae" in their "cap" iovar, such as the CYW55500).  This needs mbedTLS, and the port must
// provide:
// - CYW43_SAE_SCHEDULE_WORK(), which arranges for cyw43_wifi_sae_process(&cyw43_state) to be
//   called soon from a context that can take a while and allocate memory (not from cyw43_poll);
// - CYW43_SAE_SCHEDULE_WORK_AFTER_MS(ms), which does the same but no sooner than ms milliseconds
//   from now (later is fine), replacing any earlier request of this kind.  It is used to resend
//   frames when the AP doesn't answer;
// - int cyw43_hal_random(void *ctx, unsigned char *buf, size_t len), which fills buf with
//   cryptographically secure random bytes and returns 0 (ctx is unused).
#ifndef CYW43_ENABLE_SAE_HOST
#define CYW43_ENABLE_SAE_HOST (0)
#endif

#if CYW43_ENABLE_SAE_HOST && !CYW43_CHIP_55500
// Other chips do SAE in their firmware, given the password with "sae_password".
#error "CYW43_ENABLE_SAE_HOST is only for the CYW55500"
#endif

#if CYW43_ENABLE_SAE_HOST && (!defined(CYW43_SAE_SCHEDULE_WORK) || !defined(CYW43_SAE_SCHEDULE_WORK_AFTER_MS))
#error "CYW43_ENABLE_SAE_HOST needs the port to define CYW43_SAE_SCHEDULE_WORK() and CYW43_SAE_SCHEDULE_WORK_AFTER_MS(ms)"
#endif

// Use the WLAN MAC address that's stored in the chip, instead of getting one from cyw43_hal_get_mac.
#ifndef CYW43_USE_OTP_MAC
#define CYW43_USE_OTP_MAC (0)
#endif

// Use the Bluetooth address that's stored in the chip, instead of getting one from cyw43_hal_get_mac.
// Only for Bluetooth over UART.  Only enable this if the chip is known to have an address assigned.
#ifndef CYW43_USE_OTP_BDADDR
#define CYW43_USE_OTP_BDADDR (0)
#endif

#ifndef CYW43_GPIO
#define CYW43_GPIO (0)
#endif

#ifndef CYW43_PRINTF
#include <stdio.h>
#define CYW43_PRINTF(...) printf(__VA_ARGS__)
#endif

#ifndef CYW43_VDEBUG
#define CYW43_VDEBUG(...) (void)0
#define CYW43_VERBOSE_DEBUG 0
#endif

#ifndef CYW43_DEBUG
#ifdef NDEBUG
#define CYW43_DEBUG(...) (void)0
#else
#define CYW43_DEBUG(...) CYW43_PRINTF(__VA_ARGS__)
#endif
#endif

#ifndef CYW43_INFO
#define CYW43_INFO(...) CYW43_PRINTF(__VA_ARGS__)
#endif

#ifndef CYW43_WARN
#define CYW43_WARN(...) CYW43_PRINTF("[CYW43] " __VA_ARGS__)
#endif

#ifndef CYW43_FAIL_FAST_CHECK
#define CYW43_FAIL_FAST_CHECK(res) (res)
#endif

// This should be defined by the port if needed, to let background processes
// run during long blocking operations such as WiFi initialisation.
#ifndef CYW43_EVENT_POLL_HOOK
#define CYW43_EVENT_POLL_HOOK
#endif

#ifndef CYW43_DEFAULT_IP_STA_ADDRESS
#define CYW43_DEFAULT_IP_STA_ADDRESS LWIP_MAKEU32(0, 0, 0, 0)
#endif

#ifndef CYW43_DEFAULT_IP_AP_ADDRESS
#define CYW43_DEFAULT_IP_AP_ADDRESS LWIP_MAKEU32(192, 168, 4, 1)
#endif

#ifndef CYW43_DEFAULT_IP_MASK
#define CYW43_DEFAULT_IP_MASK LWIP_MAKEU32(255, 255, 255, 0)
#endif

#ifndef CYW43_DEFAULT_IP_STA_GATEWAY
#define CYW43_DEFAULT_IP_STA_GATEWAY LWIP_MAKEU32(192, 168, 0, 1)
#endif

#ifndef CYW43_DEFAULT_IP_AP_GATEWAY
#define CYW43_DEFAULT_IP_AP_GATEWAY LWIP_MAKEU32(192, 168, 4, 1)
#endif

#ifndef CYW43_DEFAULT_IP_DNS
#define CYW43_DEFAULT_IP_DNS LWIP_MAKEU32(8, 8, 8, 8)
#endif

// Hook for any additional TCP/IP initialization than needs to be done.
// Called after the netif specified by `itf` has been set up.
#ifndef CYW43_CB_TCPIP_INIT_EXTRA
#define CYW43_CB_TCPIP_INIT_EXTRA(self, itf) do { } while (0)
#endif

// Hook for any additional TCP/IP deinitialization than needs to be done.
// Called before the netif specified by `itf` is removed.
#ifndef CYW43_CB_TCPIP_DEINIT_EXTRA
#define CYW43_CB_TCPIP_DEINIT_EXTRA(self, itf) do { } while (0)
#endif
