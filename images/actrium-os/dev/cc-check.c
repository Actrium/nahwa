// NVML v1 ABI for the pinned driver. Query state without changing GPU readiness.
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

typedef struct { uint32_t version, environment, cc, devtools, multi; } Settings;
typedef struct { uint32_t cpu, gpu; } Caps;

extern int nvmlInit_v2(void);
extern int nvmlShutdown(void);
extern int nvmlSystemGetConfComputeSettings(Settings *);
extern int nvmlSystemGetConfComputeCapabilities(Caps *);
extern int nvmlSystemGetConfComputeGpusReadyState(uint32_t *);

enum { SETTINGS_V1 = 0x1000014, PROD = 2, TDX = 2, ENABLED = 1, WAIT = 2 };
_Static_assert(sizeof(Settings) == 20 && sizeof(Caps) == 8, "invalid NVML ABI");

static int inspect(void) {
    Settings s = {SETTINGS_V1, UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX};
    Caps c = {UINT32_MAX, UINT32_MAX};
    uint32_t ready = UINT32_MAX;
    int a = nvmlSystemGetConfComputeSettings(&s);
    int b = nvmlSystemGetConfComputeCapabilities(&c);
    int r = nvmlSystemGetConfComputeGpusReadyState(&ready);
    printf("ACTRIUM_NVML settings_rc=%d caps_rc=%d ready_rc=%d "
           "env=%u cc=%u devtools=%u multi=%u cpu=%u gpu=%u ready=%u\n",
           a, b, r, s.environment, s.cc, s.devtools, s.multi, c.cpu, c.gpu, ready);
    if (a || b || r || s.version != SETTINGS_V1 || s.environment != PROD ||
        s.cc != ENABLED || s.devtools || s.multi || c.cpu != TDX ||
        c.gpu != ENABLED || ready > 1)
        return 1;
    return ready ? 0 : WAIT;
}

int main(void) {
    int rc = nvmlInit_v2();
    if (rc) {
        printf("ACTRIUM_NVML init_rc=%d\n", rc);
        return 1;
    }
    for (int i = 0; i <= 10; i++) {
        rc = inspect();
        if (rc != WAIT || i == 10)
            break;
        sleep(1);
    }
    return nvmlShutdown() ? 1 : rc;
}
