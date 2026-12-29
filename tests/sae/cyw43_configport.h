#ifndef CYW43_INCLUDED_CONFIGPORT_H
#define CYW43_INCLUDED_CONFIGPORT_H

#define CYW43_CHIP_55500 (1)
#define CYW43_ENABLE_SAE_HOST (1)
#define CYW43_SAE_SCHEDULE_WORK() do { } while (0)
#define CYW43_SAE_SCHEDULE_WORK_AFTER_MS(ms) do { (void)(ms); } while (0)

// Count lock entries to check that cyw43_sae_sta_process releases the lock.
extern int test_lock_depth;
#define CYW43_THREAD_ENTER do { ++test_lock_depth; } while (0)
#define CYW43_THREAD_EXIT do { --test_lock_depth; } while (0)

#endif // CYW43_INCLUDED_CONFIGPORT_H
