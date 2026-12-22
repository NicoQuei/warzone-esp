// --- Minimal kernel driver for warzone-esp. ---------------------------------
//
// Built separately with the WDK. Not linked into warzone_esp.exe. The exe
// loads this .sys into kernel space by writing its image bytes over a
// kernel-executable buffer allocated via a BYOVD primitive (see
// src/driver/mapper.cpp), then calling the entry point with a
// hand-constructed DRIVER_OBJECT.
//
// The driver creates a session-random device + symlink name that the
// usermode side was told at map-time, opens no file on disk, and processes
// two IOCTLs:
//
//   IOCTL_WZESP_PID  — look up a process by image name, return pid + main
//                      module base/size via PsGetProcessSectionBaseAddress
//                      + probing the first module via PEB.
//
//   IOCTL_WZESP_READ — MmCopyVirtualMemory from the target process's VA
//                      space into the caller's buffer. The caller never
//                      opens a handle to the target process.
//
// The device name string is a placeholder in .data; the mapper patches it
// with the random name before calling DriverEntry.
//
// Build: driver/warzone_esp.inf + driver/warzone_esp.rc + this .c, in a
// WDK "KMDF Empty Driver" project with KMDF disabled (set to WDM) and
// signed with a test cert for development. For production the mapper
// manual-maps unsigned.
//
// ---------------------------------------------------------------------------

#include <ntifs.h>
#include <ntddk.h>

#include "../src/driver/ioctl.h"

// Patched by the mapper before DriverEntry runs. 12 wchars + NUL.
__declspec(dllexport) wchar_t g_device_name[16] =
    L"__WZESP_PLACEH__";   // mapper writes a random 12-char name here

static UNICODE_STRING g_device_u    = {0};
static UNICODE_STRING g_symlink_u   = {0};
static PDEVICE_OBJECT g_device_obj  = NULL;

// Forward-declare the only exported helper we don't include a header for.
NTKERNELAPI NTSTATUS MmCopyVirtualMemory(
    PEPROCESS SourceProcess,
    PVOID     SourceAddress,
    PEPROCESS TargetProcess,
    PVOID     TargetAddress,
    SIZE_T    BufferSize,
    KPROCESSOR_MODE PreviousMode,
    PSIZE_T   ReturnSize
);

static NTSTATUS handle_pid(PIRP irp, PIO_STACK_LOCATION sp) {
    if (sp->Parameters.DeviceIoControl.InputBufferLength < sizeof(WzespPidRequest))
        return STATUS_INVALID_PARAMETER;
    if (sp->Parameters.DeviceIoControl.OutputBufferLength < sizeof(WzespPidResponse))
        return STATUS_BUFFER_TOO_SMALL;

    WzespPidRequest*  req = (WzespPidRequest*)irp->AssociatedIrp.SystemBuffer;
    WzespPidResponse* res = (WzespPidResponse*)irp->AssociatedIrp.SystemBuffer;

    // Keep the image name local because req and res share SystemBuffer.
    wchar_t image[64] = {0};
    for (int i = 0; i < 63 && req->image_name[i] != 0; ++i) image[i] = req->image_name[i];

    RtlZeroMemory(res, sizeof(*res));

    // Walk PsGetNextProcess.
    PEPROCESS proc = NULL;
    for (proc = PsGetNextProcess(NULL); proc != NULL; proc = PsGetNextProcess(proc)) {
        PUNICODE_STRING name = NULL;
        if (!NT_SUCCESS(SeLocateProcessImageName(proc, &name)) || !name) continue;

        // Compare the basename (after last backslash) of name->Buffer against image[].
        USHORT chars = name->Length / sizeof(wchar_t);
        USHORT base_start = 0;
        for (USHORT i = 0; i < chars; ++i)
            if (name->Buffer[i] == L'\\' || name->Buffer[i] == L'/') base_start = i + 1;

        int matches = 1;
        for (USHORT i = 0; i < chars - base_start; ++i) {
            wchar_t a = name->Buffer[base_start + i];
            wchar_t b = image[i];
            if (a >= L'A' && a <= L'Z') a = (wchar_t)(a + (L'a' - L'A'));
            if (b >= L'A' && b <= L'Z') b = (wchar_t)(b + (L'a' - L'A'));
            if (a != b) { matches = 0; break; }
            if (b == 0) break;
        }

        ExFreePool(name);
        if (!matches) continue;

        res->pid = (uint32_t)(ULONG_PTR)PsGetProcessId(proc);
        res->module_base = (uint64_t)PsGetProcessSectionBaseAddress(proc);

        // Module size: not directly exposed; query the main module's
        // SizeOfImage via the PE header.
        KAPC_STATE apc;
        KeStackAttachProcess(proc, &apc);
        __try {
            unsigned char* base = (unsigned char*)res->module_base;
            if (base) {
                IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;
                if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
                    IMAGE_NT_HEADERS64* nt = (IMAGE_NT_HEADERS64*)(base + dos->e_lfanew);
                    if (nt->Signature == IMAGE_NT_SIGNATURE) {
                        res->module_size = nt->OptionalHeader.SizeOfImage;
                    }
                }
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            res->module_size = 0;
        }
        KeUnstackDetachProcess(&apc);

        PsDereferenceProcess(proc);
        break;
    }

    irp->IoStatus.Information = sizeof(*res);
    return STATUS_SUCCESS;
}

static NTSTATUS handle_read(PIRP irp, PIO_STACK_LOCATION sp) {
    if (sp->Parameters.DeviceIoControl.InputBufferLength < sizeof(WzespReadRequest))
        return STATUS_INVALID_PARAMETER;

    WzespReadRequest* req = (WzespReadRequest*)irp->AssociatedIrp.SystemBuffer;
    const ULONG out_cap = sp->Parameters.DeviceIoControl.OutputBufferLength;
    if (req->size == 0 || req->size > out_cap || req->size > (1u << 20)) // bound to 1 MiB
        return STATUS_INVALID_PARAMETER;

    PEPROCESS target = NULL;
    NTSTATUS st = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)req->pid, &target);
    if (!NT_SUCCESS(st)) return st;

    SIZE_T copied = 0;
    st = MmCopyVirtualMemory(target, (PVOID)(ULONG_PTR)req->address,
                             PsGetCurrentProcess(),
                             irp->AssociatedIrp.SystemBuffer,
                             req->size, KernelMode, &copied);
    ObDereferenceObject(target);

    if (!NT_SUCCESS(st)) return st;
    irp->IoStatus.Information = copied;
    return STATUS_SUCCESS;
}

static NTSTATUS DispatchDeviceControl(PDEVICE_OBJECT dev, PIRP irp) {
    UNREFERENCED_PARAMETER(dev);
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
    NTSTATUS st;
    switch (sp->Parameters.DeviceIoControl.IoControlCode) {
        case IOCTL_WZESP_PID:  st = handle_pid(irp, sp);  break;
        case IOCTL_WZESP_READ: st = handle_read(irp, sp); break;
        default:               st = STATUS_INVALID_DEVICE_REQUEST;
                               irp->IoStatus.Information = 0;
    }
    irp->IoStatus.Status = st;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return st;
}

static NTSTATUS DispatchPassthrough(PDEVICE_OBJECT dev, PIRP irp) {
    UNREFERENCED_PARAMETER(dev);
    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static VOID DriverUnload(PDRIVER_OBJECT drv) {
    if (g_symlink_u.Buffer) IoDeleteSymbolicLink(&g_symlink_u);
    if (g_device_obj) IoDeleteDevice(g_device_obj);
    UNREFERENCED_PARAMETER(drv);
}

NTSTATUS DriverEntry(PDRIVER_OBJECT drv, PUNICODE_STRING reg_path) {
    UNREFERENCED_PARAMETER(reg_path);

    // Compose the device + symlink paths from the random name the mapper
    // patched into g_device_name.
    wchar_t dev_buf[64] = {0};
    wchar_t sym_buf[64] = {0};
    RtlStringCbPrintfW(dev_buf, sizeof(dev_buf), L"\\Device\\%s",   g_device_name);
    RtlStringCbPrintfW(sym_buf, sizeof(sym_buf), L"\\??\\%s",       g_device_name);
    RtlInitUnicodeString(&g_device_u,  dev_buf);
    RtlInitUnicodeString(&g_symlink_u, sym_buf);

    NTSTATUS st = IoCreateDevice(drv, 0, &g_device_u, FILE_DEVICE_UNKNOWN,
                                 FILE_DEVICE_SECURE_OPEN, FALSE, &g_device_obj);
    if (!NT_SUCCESS(st)) return st;

    st = IoCreateSymbolicLink(&g_symlink_u, &g_device_u);
    if (!NT_SUCCESS(st)) {
        IoDeleteDevice(g_device_obj);
        g_device_obj = NULL;
        return st;
    }

    drv->MajorFunction[IRP_MJ_CREATE]         = DispatchPassthrough;
    drv->MajorFunction[IRP_MJ_CLOSE]          = DispatchPassthrough;
    drv->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchDeviceControl;
    drv->DriverUnload                         = DriverUnload;

    g_device_obj->Flags |= DO_BUFFERED_IO;
    g_device_obj->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}
