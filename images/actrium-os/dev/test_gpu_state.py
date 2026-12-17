"""Exercise the guest probe against synthetic NVML responses without a GPU."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class ConfidentialGpuState(unittest.TestCase):
    @unittest.skipUnless(shutil.which("cc"), "C compiler unavailable")
    def test_only_ready_production_tdx_is_accepted(self):
        probe = Path(__file__).with_name("cc-check.c").resolve()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stub = root / "test.c"
            stub.write_text(r"""
#include <assert.h>
#define main probe_main
#include "cc-check.c"
#undef main

static int scenario, attempts, closed;
unsigned int sleep(unsigned int seconds) { assert(seconds == 1); return 0; }
int nvmlInit_v2(void) { return scenario == 1; }
int nvmlShutdown(void) { closed++; return scenario == 2; }
int nvmlSystemGetConfComputeSettings(Settings *s) {
    assert(s->version == 0x1000014);
    s->environment = scenario == 3 ? 1 : 2;
    s->cc = scenario == 4 ? 0 : 1;
    s->devtools = scenario == 5;
    s->multi = scenario == 6;
    return scenario == 7;
}
int nvmlSystemGetConfComputeCapabilities(Caps *c) {
    c->cpu = scenario == 8 ? 3 : 2;
    c->gpu = scenario == 9 ? 0 : 1;
    return scenario == 10;
}
int nvmlSystemGetConfComputeGpusReadyState(uint32_t *ready) {
    attempts++;
    *ready = scenario == 11 ? 2 : scenario == 12 ? 0 : scenario == 14 ? attempts > 1 : 1;
    return scenario == 13;
}
int main(void) {
    for (scenario = 0; scenario <= 14; ++scenario) {
        attempts = closed = 0;
        assert((probe_main() == 0) == (scenario == 0 || scenario == 14));
        assert(closed == (scenario != 1));
        if (scenario == 12) assert(attempts == 11);
        if (scenario == 14) assert(attempts == 2);
    }
}
""")
            exe = root / "test"
            subprocess.run(["cc", "-std=c11", "-Wall", "-Werror", "-I", probe.parent,
                            stub, "-o", exe], check=True, timeout=30)
            subprocess.run([exe], stdout=subprocess.DEVNULL, check=True, timeout=10)
