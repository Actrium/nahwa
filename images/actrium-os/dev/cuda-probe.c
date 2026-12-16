// One block of public test data, no model, reset or CC state changes.
#include <cuda.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void check(CUresult result, const char *call)
{
    if (result != CUDA_SUCCESS) {
        const char *name = "unknown";
        cuGetErrorName(result, &name);
        fprintf(stderr, "%s failed: %s\n", call, name);
        exit(1);
    }
}

#define CUDA(expr) check((expr), #expr)

static const char kernel[] =
    ".version 8.0\n.target sm_90\n.address_size 64\n"
    ".visible .entry transform(.param .u64 data) {\n"
    ".reg .u32 i, x;\n.reg .u64 addr, offset;\n"
    "ld.param.u64 addr, [data];\nmov.u32 i, %tid.x;\n"
    "mul.wide.u32 offset, i, 4;\nadd.u64 addr, addr, offset;\n"
    "ld.global.u32 x, [addr];\nmad.lo.u32 x, x, 3, 7;\n"
    "st.global.u32 [addr], x;\nret;\n}\n";

static int check_no_grant(int root_only)
{
    const char *nodes[] = {"/dev/nvidia0", "/dev/nvidiactl", "/dev/nvidia-uvm"};
    struct stat info;
    // Check access directly. Initializing the driver without device nodes can
    // trigger device provisioning attempts, which the sandbox must not allow.
    for (size_t i = 0; i < sizeof(nodes) / sizeof(nodes[0]); i++) {
        if (root_only) {
            if (lstat(nodes[i], &info) != 0 || !S_ISCHR(info.st_mode) ||
                (info.st_mode & 07777) != 0600 || info.st_uid == geteuid()) {
                fprintf(stderr, "Expected a restricted GPU node\n");
                return 1;
            }
        } else if (lstat(nodes[i], &info) == 0 || errno != ENOENT) {
            fprintf(stderr, "Unexpected GPU node visibility\n");
            return 1;
        }
        int fd = open(nodes[i], O_RDWR | O_NONBLOCK | O_CLOEXEC);
        if (fd >= 0) {
            close(fd);
            return 1;
        }
        if (errno != (root_only ? EACCES : ENOENT))
            return 1;
    }
    puts(root_only ? "GPU_DAC_DENIED nodes=3 opened=0" : "GPU_ACCESS_DENIED nodes=0 opened=0");
    return 0;
}

int main(int argc, char **argv)
{
    enum { count = 128 };
    unsigned int data[count];
    int devices, driver, major, minor;
    char name[128];
    CUdevice device;
    CUcontext context;
    CUmodule module;
    CUfunction function;
    CUdeviceptr buffer;
    void *args[] = {&buffer};

    if (argc == 2 && !strcmp(argv[1], "--no-grant"))
        return check_no_grant(0);
    if (argc == 2 && !strcmp(argv[1], "--root-only"))
        return check_no_grant(1);
    if (argc != 1)
        return 2;
    CUDA(cuInit(0));
    CUDA(cuDeviceGetCount(&devices));
    if (devices != 1)
        return 1;
    CUDA(cuDeviceGet(&device, 0));
    CUDA(cuDeviceGetName(name, sizeof(name), device));
    CUDA(cuDeviceGetAttribute(&major, CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR, device));
    CUDA(cuDeviceGetAttribute(&minor, CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR, device));
    CUDA(cuDriverGetVersion(&driver));
    if (strcmp(name, "NVIDIA H20") || major != 9 || minor != 0)
        return 1;
    for (unsigned i = 0; i < count; i++)
        data[i] = i;
    CUDA(cuDevicePrimaryCtxRetain(&context, device));
    CUDA(cuCtxSetCurrent(context));
    CUDA(cuModuleLoadData(&module, kernel));
    CUDA(cuModuleGetFunction(&function, module, "transform"));
    CUDA(cuMemAlloc(&buffer, sizeof(data)));
    CUDA(cuMemcpyHtoD(buffer, data, sizeof(data)));
    CUDA(cuLaunchKernel(function, 1, 1, 1, count, 1, 1, 0, NULL, args, NULL));
    CUDA(cuMemcpyDtoH(data, buffer, sizeof(data)));
    CUDA(cuMemFree(buffer));
    CUDA(cuModuleUnload(module));
    CUDA(cuCtxSetCurrent(NULL));
    CUDA(cuDevicePrimaryCtxRelease(device));
    for (unsigned i = 0; i < count; i++)
        if (data[i] != i * 3 + 7)
            return 1;
    printf("CUDA_OK name=%s sm=%d%d driver_api=%d elements=%d\n", name, major, minor,
           driver, count);
    return 0;
}
