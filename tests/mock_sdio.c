#include <assert.h>
#include "src/cyw43.h"
#include "src/cyw43_internal.h"

#if CYW43_CHIP_55500
// RAM from the TRX header location (0x3a1000) up to the end of RAM (0x480000).
#define BACKPLANE_BASE_ADDRESS      (0x003a1000)
#define BACKPLANE_RAM_SIZE          (0x480000 - 0x3a1000)
#else
#define BACKPLANE_BASE_ADDRESS      (0x00000000)
#define BACKPLANE_RAM_SIZE          (512 * 1024)
#endif
#define CHIPCOMMON_BASE_ADDRESS     (0x18000000)

// BUS_FUNCTION addresses.
#define SDIOD_CCCR_IOEN             (0x02)
#define SDIOD_CCCR_IORDY            (0x03)
#define SDIOD_CCCR_BLKSIZE_0        (0x10)
#define SDIOD_CCCR_SPEED_CONTROL    (0x13)
#define SDIOD_CCCR_BRCM_CARDCAP     (0xf0)

// BACKPLANE_FUNCTION addresses.
#define SDIO_BACKPLANE_ADDRESS_LOW  (0x1000a)
#define SDIO_BACKPLANE_ADDRESS_MID  (0x1000b)
#define SDIO_BACKPLANE_ADDRESS_HIGH (0x1000c)
#define SDIO_CHIP_CLOCK_CSR         (0x1000e)
#define SDIO_REG_DAR_H2D_MSG_0      (0x10030)
#define SDIO_REG_DAR_D2H_MSG_0      (0x10038)

#define SDIO_FUNC_ENABLE_1          (0x02)
#define SDIO_FUNC_READY_1           (0x02)
#define SBSDIO_ALP_AVAIL            (0x40)
#define SBSDIO_HT_AVAIL             (0x80)

static uint8_t sdiod_cccr_blksize_0;
static uint32_t sdio_backplane_cur_addr = 0;
static uint8_t backplane_ram[BACKPLANE_RAM_SIZE];

#if CYW43_CHIP_55500
// Emulation of the CYW55500 ROM bootloader handshake.
#define SDIO_CORE_CHIPID            (0x18003330)
#define MOCK_CHIP_ID                (0x0001d8cc) // 55500 rev 1
#define BLHS_H2D_DL_FW_START        (1 << 0)
#define BLHS_H2D_DL_FW_DONE         (1 << 1)
#define BLHS_H2D_DL_NVRAM_DONE      (1 << 2)
#define BLHS_D2H_READY              (1 << 1)
#define BLHS_D2H_VALDN_RESULT       (1 << 5)
#define BLHS_D2H_VALDN_DONE         (1 << 6)

static uint8_t blhs_h2d;
static uint8_t blhs_d2h;

static uint32_t mock_get_le32(uint32_t addr) {
    const uint8_t *p = &backplane_ram[addr - BACKPLANE_BASE_ADDRESS];
    return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24;
}

static void mock_blhs_write_h2d(uint8_t val) {
    printf("mock: h2d=0x%02x\n", val);
    if (val == 0) {
        blhs_d2h = BLHS_D2H_READY;
    }
    if ((val & BLHS_H2D_DL_FW_DONE) && !(blhs_h2d & BLHS_H2D_DL_FW_DONE)) {
        // Check the TRX header was written just below the start of RAM.
        uint32_t magic = mock_get_le32(0x3a1000);
        uint32_t len = mock_get_le32(0x3a1004);
        printf("mock: TRX magic=0x%08x len=%u\n", magic, len);
        blhs_d2h |= BLHS_D2H_VALDN_DONE;
        if (magic == 0x30524448) {
            blhs_d2h |= BLHS_D2H_VALDN_RESULT;
        }
    }
    if ((val & BLHS_H2D_DL_NVRAM_DONE) && !(blhs_h2d & BLHS_H2D_DL_NVRAM_DONE)) {
        // Check the NVRAM size word at the end of RAM, and the NVRAM just below it.
        uint32_t sz = mock_get_le32(0x47fffc);
        uint32_t words = sz & 0xffff;
        uint32_t nvram_addr = 0x47fffc - words * 4;
        printf("mock: NVRAM size word=0x%08x valid=%u addr=0x%06x start=\"%.10s\"\n",
            sz, (sz >> 16) == (~words & 0xffff), nvram_addr,
            (const char *)&backplane_ram[nvram_addr - BACKPLANE_BASE_ADDRESS]);
    }
    blhs_h2d = val;
}
#endif

void cyw43_sdio_init(void) {
    printf("cyw43_sdio_init()\n");
}

void cyw43_sdio_reinit(void) {
    printf("cyw43_sdio_reinit()\n");
}

void cyw43_sdio_deinit(void) {
    printf("cyw43_sdio_deinit()\n");
}

void cyw43_sdio_set_irq(bool enable) {
    printf("cyw43_sdio_set_irq(%u)\n", enable);
}

void cyw43_sdio_enable_high_speed_4bit(void) {
    printf("cyw43_sdio_enable_high_speed_4bit()\n");
}

int cyw43_sdio_transfer(uint32_t cmd, uint32_t arg, uint32_t *resp) {
    printf("cyw43_sdio_transfer(cmd=%u, arg=%08x)\n", cmd, arg);
    if (resp != NULL) {
        *resp = 0;
    }
    if (cmd == 52) {
        uint32_t write = (arg >> 31) & 1;
        uint32_t fn = (arg >> 28) & 0x7;
        uint32_t addr = (arg >> 9) & 0x1ffff;
        uint32_t val = arg & 0xff;
        if (fn == BUS_FUNCTION) {
            if (addr == SDIOD_CCCR_IOEN) {
                if (write == 0) {
                    *resp = SDIO_FUNC_ENABLE_1;
                }
            } else if (addr == SDIOD_CCCR_IORDY) {
                if (write == 0) {
                    *resp = SDIO_FUNC_READY_1;
                }
            } else if (addr == SDIOD_CCCR_BLKSIZE_0) {
                if (write == 0) {
                    *resp = sdiod_cccr_blksize_0;
                } else {
                    sdiod_cccr_blksize_0 = val;
                }
            } else if (addr == SDIOD_CCCR_SPEED_CONTROL) {
                if (write == 0) {
                    *resp = 1; // bus supports high-speed mode
                }
            #if CYW43_CHIP_55500
            } else if (addr == SDIOD_CCCR_BRCM_CARDCAP) {
                if (write == 0) {
                    *resp = 0xc0; // secure mode, chip ID present
                }
            #endif
            }
        } else if (fn == BACKPLANE_FUNCTION) {
            if (addr == SDIO_BACKPLANE_ADDRESS_LOW) {
                sdio_backplane_cur_addr = (sdio_backplane_cur_addr & 0xffff00ff) | (val << 8);
            } else if (addr == SDIO_BACKPLANE_ADDRESS_MID) {
                sdio_backplane_cur_addr = (sdio_backplane_cur_addr & 0xff00ffff) | (val << 16);
            } else if (addr == SDIO_BACKPLANE_ADDRESS_HIGH) {
                sdio_backplane_cur_addr = (sdio_backplane_cur_addr & 0x00ffffff) | (val << 24);
            } else if (addr == SDIO_CHIP_CLOCK_CSR) {
                if (write == 0) {
                    *resp = SBSDIO_ALP_AVAIL | SBSDIO_HT_AVAIL;
                }
            #if CYW43_CHIP_55500
            } else if (addr == SDIO_REG_DAR_H2D_MSG_0) {
                if (write == 0) {
                    *resp = blhs_h2d;
                } else {
                    mock_blhs_write_h2d(val);
                }
            } else if (addr == SDIO_REG_DAR_D2H_MSG_0) {
                if (write == 0) {
                    *resp = blhs_d2h;
                }
            #endif
            }
        }
    }
    return 0;
}

int cyw43_sdio_transfer_cmd53(uint32_t block_size, uint32_t arg, size_t len, uint8_t *buf) {
    printf("cyw43_sdio_transfer_cmd53(block_size=%u, arg=%08x, len=%u)\n", block_size, arg, len);

    // Decode parameters.
    uint32_t write = (arg >> 31) & 1;
    uint32_t fn = (arg >> 28) & 0x7;
    uint32_t block_mode = (arg >> 27) & 1;
    uint32_t addr = (arg >> 9) & 0x1ffff;
    uint32_t sz = arg & 0x1ff;

    // Validate parameters.
    if (block_mode == 0) {
        assert(block_size == 1);
        assert((sz == 0 && len == 512) || sz == len);
    } else {
        assert(block_size == 64);
        assert(sz * 64 == len);
    }

    // Ignore SBSDIO_SB_ACCESS_2_4B_FLAG.
    addr &= 0x7fff;

    if (fn == BACKPLANE_FUNCTION) {
        addr += sdio_backplane_cur_addr;
        if (addr < CHIPCOMMON_BASE_ADDRESS) {
            // Read/write backplane memory.
            // Unsigned arithmetic, so this also catches addr < BACKPLANE_BASE_ADDRESS.
            assert(addr - BACKPLANE_BASE_ADDRESS <= BACKPLANE_RAM_SIZE);
            assert(addr - BACKPLANE_BASE_ADDRESS + len <= BACKPLANE_RAM_SIZE);
            if (write) {
                memcpy(&backplane_ram[addr - BACKPLANE_BASE_ADDRESS], buf, len);
            } else {
                memcpy(buf, &backplane_ram[addr - BACKPLANE_BASE_ADDRESS], len);
            }
        }
        #if CYW43_CHIP_55500
        else if (addr == SDIO_CORE_CHIPID && !write && len == 4) {
            uint32_t id = MOCK_CHIP_ID;
            memcpy(buf, &id, 4);
        }
        #endif
    }

    return 0;
}
