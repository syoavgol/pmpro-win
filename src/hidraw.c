#include "hidraw.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setupapi.h>
#include <hidsdi.h>
#include <hidpi.h>

#ifdef _MSC_VER
#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "hid.lib")
#endif

typedef struct {
    HANDLE h;
    HANDLE read_ev;
    HANDLE write_ev;
    OVERLAPPED read_ol;
    unsigned char *read_buf;
    unsigned char *write_buf;
    USHORT in_len;
    USHORT out_len;
    int read_pending;
} win_hid;

static void win_fmt_err(DWORD code, char *out, size_t cap)
{
    char msg[192] = {0};
    DWORD n = FormatMessageA(
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        NULL, code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        msg, (DWORD)(sizeof msg - 1), NULL);
    while (n > 0 && (msg[n - 1] == '\r' || msg[n - 1] == '\n' || msg[n - 1] == ' '))
        msg[--n] = '\0';
    if (n > 0)
        snprintf(out, cap, "%s (Win32 error %lu)", msg, (unsigned long)code);
    else
        snprintf(out, cap, "Win32 error %lu", (unsigned long)code);
}

static bool path_has_vid_pid(const char *dev_path)
{
    char needle[32], lower[256];
    snprintf(needle, sizeof needle, "vid_%04x&pid_%04x", PMPRO_VID, PMPRO_PID);
    size_t i = 0;
    for (; dev_path[i] && i + 1 < sizeof lower; ++i) {
        char c = dev_path[i];
        lower[i] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
    }
    lower[i] = '\0';
    return strstr(lower, needle) != NULL;
}

const char *pmpro_short_path(const pmpro_dev *d)
{
    if (!d || !d->path[0])
        return "USB HID";
    if (strncmp(d->path, "\\\\?\\", 4) == 0 || strncmp(d->path, "\\\\.\\", 4) == 0)
        return "USB HID 1629:1831";
    return d->path;
}

bool pmpro_find(char *path, size_t n)
{
    GUID guid;
    HidD_GetHidGuid(&guid);

    HDEVINFO devs = SetupDiGetClassDevsA(
        &guid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (devs == INVALID_HANDLE_VALUE)
        return false;

    char best[256] = {0};
    int best_rank = 0;

    SP_DEVICE_INTERFACE_DATA ifdata;
    ifdata.cbSize = sizeof ifdata;

    for (DWORD idx = 0; SetupDiEnumDeviceInterfaces(devs, NULL, &guid, idx, &ifdata); ++idx) {
        DWORD req = 0;
        SetupDiGetDeviceInterfaceDetailA(devs, &ifdata, NULL, 0, &req, NULL);
        if (req == 0 || req > 4096)
            continue;

        SP_DEVICE_INTERFACE_DETAIL_DATA_A *det = malloc(req);
        if (!det)
            continue;
        det->cbSize = sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_A);

        if (SetupDiGetDeviceInterfaceDetailA(devs, &ifdata, det, req, NULL, NULL)) {
            /* Open with dwDesiredAccess = 0 so metadata queries succeed without
             * tripping access-denied locks on unrelated system HID keyboards/mice. */
            HANDLE h = CreateFileA(det->DevicePath, 0,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   NULL, OPEN_EXISTING, 0, NULL);
            int rank = 0;
            if (h != INVALID_HANDLE_VALUE) {
                HIDD_ATTRIBUTES attr;
                attr.Size = sizeof attr;
                if (HidD_GetAttributes(h, &attr) &&
                    attr.VendorID == PMPRO_VID && attr.ProductID == PMPRO_PID) {
                    rank = 1;
                    PHIDP_PREPARSED_DATA ppd = NULL;
                    if (HidD_GetPreparsedData(h, &ppd)) {
                        HIDP_CAPS caps;
                        if (HidP_GetCaps(ppd, &caps) == HIDP_STATUS_SUCCESS) {
                            if (caps.UsagePage == PMPRO_USAGE_PAGE)
                                rank = 3;
                            else if (caps.OutputReportByteLength > 0)
                                rank = 2;
                        }
                        HidD_FreePreparsedData(ppd);
                    }
                }
                CloseHandle(h);
            } else if (path_has_vid_pid(det->DevicePath)) {
                rank = 1;
            }

            if (rank > best_rank) {
                snprintf(best, sizeof best, "%s", det->DevicePath);
                best_rank = rank;
                if (rank == 3) {
                    free(det);
                    break;
                }
            }
        }
        free(det);
    }

    SetupDiDestroyDeviceInfoList(devs);
    if (best_rank > 0) {
        snprintf(path, n, "%s", best);
        return true;
    }
    return false;
}

bool pmpro_open(pmpro_dev *d, const char *path)
{
    d->fd = -1;
    d->win = NULL;
    d->io_err = false;
    d->reconnecting = false;
    d->err[0] = '\0';
    d->path[0] = '\0';

    if (path && path[0]) {
        snprintf(d->path, sizeof d->path, "%s", path);
    } else if (!pmpro_find(d->path, sizeof d->path)) {
        snprintf(d->err, sizeof d->err,
                 "PM-Pro (1629:1831) not found — is it plugged in?");
        return false;
    }

    HANDLE h = CreateFileA(d->path, GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        char werr[160];
        win_fmt_err(GetLastError(), werr, sizeof werr);
        snprintf(d->err, sizeof d->err, "open HID device: %s", werr);
        return false;
    }

    USHORT in_len = 1 + PMPRO_REPORT_LEN;
    USHORT out_len = 1 + PMPRO_REPORT_LEN;
    PHIDP_PREPARSED_DATA ppd = NULL;
    if (HidD_GetPreparsedData(h, &ppd)) {
        HIDP_CAPS caps;
        if (HidP_GetCaps(ppd, &caps) == HIDP_STATUS_SUCCESS) {
            if (caps.InputReportByteLength > 0)
                in_len = caps.InputReportByteLength;
            if (caps.OutputReportByteLength > 0)
                out_len = caps.OutputReportByteLength;
        }
        HidD_FreePreparsedData(ppd);
    }

    /* Queue up to 128 input reports in hidclass.sys so multi-report replies
     * (sector reads, nested/darkside/hardnested bursts) never drop frames. */
    HidD_SetNumInputBuffers(h, 128);

    win_hid *w = calloc(1, sizeof *w);
    if (!w) {
        CloseHandle(h);
        snprintf(d->err, sizeof d->err, "out of memory");
        return false;
    }
    w->h = h;
    w->in_len = in_len;
    w->out_len = out_len;
    w->read_buf = calloc(1, in_len);
    w->write_buf = calloc(1, out_len);
    w->read_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    w->write_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!w->read_buf || !w->write_buf || !w->read_ev || !w->write_ev) {
        if (w->read_ev) CloseHandle(w->read_ev);
        if (w->write_ev) CloseHandle(w->write_ev);
        free(w->read_buf);
        free(w->write_buf);
        free(w);
        CloseHandle(h);
        snprintf(d->err, sizeof d->err, "failed to allocate HID I/O buffers");
        return false;
    }

    d->win = w;
    d->fd = 0;
    return true;
}

void pmpro_close(pmpro_dev *d)
{
    if (!d)
        return;
    if (d->fd >= 0 && d->win) {
        win_hid *w = d->win;
        if (w->read_pending) {
            CancelIo(w->h);
            DWORD dummy = 0;
            GetOverlappedResult(w->h, &w->read_ol, &dummy, TRUE);
            w->read_pending = 0;
        }
        CloseHandle(w->h);
        CloseHandle(w->read_ev);
        CloseHandle(w->write_ev);
        free(w->read_buf);
        free(w->write_buf);
        free(w);
    }
    d->win = NULL;
    d->fd = -1;
    d->io_err = false;
}

void pmpro_flush(pmpro_dev *d)
{
    if (!d || d->fd < 0 || !d->win)
        return;
    win_hid *w = d->win;
    if (!w->read_pending)
        HidD_FlushQueue(w->h);
}

bool pmpro_write(pmpro_dev *d, const unsigned char *data, size_t len)
{
    if (!d || d->fd < 0 || !d->win) {
        if (d) {
            d->io_err = true;
            snprintf(d->err, sizeof d->err, "write: device not open");
        }
        return false;
    }
    win_hid *w = d->win;

    /* Leading report-id byte (0x00, unnumbered) + 64 data bytes. */
    memset(w->write_buf, 0, w->out_len);
    if (len > PMPRO_REPORT_LEN)
        len = PMPRO_REPORT_LEN;
    if (w->out_len > 1) {
        size_t max_pay = (size_t)(w->out_len - 1);
        if (len > max_pay)
            len = max_pay;
        memcpy(w->write_buf + 1, data, len);
    }

    ResetEvent(w->write_ev);
    OVERLAPPED ol;
    memset(&ol, 0, sizeof ol);
    ol.hEvent = w->write_ev;

    DWORD written = 0;
    BOOL ok = WriteFile(w->h, w->write_buf, w->out_len, &written, &ol);
    if (!ok) {
        DWORD err = GetLastError();
        if (err != ERROR_IO_PENDING) {
            char werr[160];
            win_fmt_err(err, werr, sizeof werr);
            snprintf(d->err, sizeof d->err, "write HID: %s", werr);
            d->io_err = true;
            return false;
        }
        DWORD wr = WaitForSingleObject(w->write_ev, 2500);
        if (wr != WAIT_OBJECT_0) {
            CancelIo(w->h);
            GetOverlappedResult(w->h, &ol, &written, TRUE);
            snprintf(d->err, sizeof d->err, "write HID: timed out");
            d->io_err = true;
            return false;
        }
        if (!GetOverlappedResult(w->h, &ol, &written, FALSE)) {
            char werr[160];
            win_fmt_err(GetLastError(), werr, sizeof werr);
            snprintf(d->err, sizeof d->err, "write HID: %s", werr);
            d->io_err = true;
            return false;
        }
    }
    return true;
}

int pmpro_read(pmpro_dev *d, unsigned char *buf, int timeout_ms)
{
    if (!d || d->fd < 0 || !d->win) {
        if (d) d->io_err = true;
        return -1;
    }
    win_hid *w = d->win;
    DWORD got = 0;

    if (!w->read_pending) {
        ResetEvent(w->read_ev);
        memset(&w->read_ol, 0, sizeof w->read_ol);
        w->read_ol.hEvent = w->read_ev;
        memset(w->read_buf, 0, w->in_len);

        BOOL ok = ReadFile(w->h, w->read_buf, w->in_len, &got, &w->read_ol);
        if (!ok) {
            DWORD err = GetLastError();
            if (err != ERROR_IO_PENDING) {
                char werr[160];
                win_fmt_err(err, werr, sizeof werr);
                snprintf(d->err, sizeof d->err, "read HID: %s", werr);
                d->io_err = true;
                return -1;
            }
            w->read_pending = 1;
        }
    }

    if (w->read_pending) {
        DWORD wait_ms = (timeout_ms < 0) ? INFINITE : (DWORD)timeout_ms;
        DWORD wr = WaitForSingleObject(w->read_ev, wait_ms);
        if (wr == WAIT_TIMEOUT)
            return 0; /* keep IRP pending so incoming reports are never lost */
        w->read_pending = 0;
        if (wr != WAIT_OBJECT_0) {
            CancelIo(w->h);
            d->io_err = true;
            return -1;
        }
        if (!GetOverlappedResult(w->h, &w->read_ol, &got, FALSE)) {
            char werr[160];
            win_fmt_err(GetLastError(), werr, sizeof werr);
            snprintf(d->err, sizeof d->err, "read HID: %s", werr);
            d->io_err = true;
            return -1;
        }
    }

    if (got == 0)
        return 0;

    /* Windows hidclass.sys always prefixes a 1-byte Report ID (0x00 when
     * unnumbered), returning 65 bytes for a 64-byte report. Strip that prefix
     * so callers receive the raw 64-byte report just like Linux hidraw. */
    const unsigned char *src = w->read_buf;
    DWORD pay = got;
    if (pay > PMPRO_REPORT_LEN) {
        src++;
        pay--;
    }
    if (pay > PMPRO_REPORT_LEN)
        pay = PMPRO_REPORT_LEN;
    memcpy(buf, src, pay);
    return (int)pay;
}

#else /* !_WIN32 (Linux hidraw) */

#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>
#include <errno.h>

const char *pmpro_short_path(const pmpro_dev *d)
{
    return (d && d->path[0]) ? d->path : "/dev/hidraw";
}

/* Match a hidraw device's uevent against our VID:PID.
 * The HID_ID line looks like: HID_ID=0003:00001629:00001831 */
static bool uevent_matches(const char *uevent_path)
{
    FILE *f = fopen(uevent_path, "r");
    if (!f)
        return false;

    char want[32];
    snprintf(want, sizeof want, "%08X:%08X", PMPRO_VID, PMPRO_PID);

    char line[256];
    bool found = false;
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, "HID_ID=", 7) == 0) {
            /* case-insensitive search for the VID:PID tail */
            for (char *p = line; *p; ++p) {
                char a = *p;
                if (a >= 'a' && a <= 'f')
                    *p = a - 32; /* upper-case hex */
            }
            if (strstr(line, want))
                found = true;
            break;
        }
    }
    fclose(f);
    return found;
}

bool pmpro_find(char *path, size_t n)
{
    DIR *d = opendir("/sys/class/hidraw");
    if (!d)
        return false;

    bool found = false;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (strncmp(e->d_name, "hidraw", 6) != 0)
            continue;
        char uevent[512];
        snprintf(uevent, sizeof uevent,
                 "/sys/class/hidraw/%s/device/uevent", e->d_name);
        if (uevent_matches(uevent)) {
            snprintf(path, n, "/dev/%s", e->d_name);
            found = true;
            break;
        }
    }
    closedir(d);
    return found;
}

bool pmpro_open(pmpro_dev *d, const char *path)
{
    d->fd = -1;
    d->win = NULL;
    d->io_err = false;
    d->reconnecting = false;
    d->err[0] = '\0';
    d->path[0] = '\0';

    if (path) {
        snprintf(d->path, sizeof d->path, "%s", path);
    } else if (!pmpro_find(d->path, sizeof d->path)) {
        snprintf(d->err, sizeof d->err,
                 "PM-Pro (1629:1831) not found — is it plugged in?");
        return false;
    }

    int fd = open(d->path, O_RDWR);
    if (fd < 0) {
        snprintf(d->err, sizeof d->err, "open %s: %s%s", d->path,
                 strerror(errno),
                 errno == EACCES
                     ? "  (install tools/99-pmpro.rules, then replug)"
                     : "");
        return false;
    }
    d->fd = fd;
    return true;
}

void pmpro_close(pmpro_dev *d)
{
    if (d->fd >= 0)
        close(d->fd);
    d->fd = -1;
    d->win = NULL;
    d->io_err = false;
}

void pmpro_flush(pmpro_dev *d)
{
    if (!d || d->fd < 0)
        return;
    unsigned char tmp[PMPRO_REPORT_LEN];
    struct pollfd pfd = {.fd = d->fd, .events = POLLIN};
    while (poll(&pfd, 1, 0) > 0 && (pfd.revents & POLLIN)) {
        if (read(d->fd, tmp, sizeof tmp) <= 0)
            break;
    }
}

bool pmpro_write(pmpro_dev *d, const unsigned char *data, size_t len)
{
    if (d->fd < 0) {
        d->io_err = true;
        snprintf(d->err, sizeof d->err, "write: device not open");
        return false;
    }
    /* leading report-id byte (0x00, unnumbered) + 64 data bytes */
    unsigned char buf[1 + PMPRO_REPORT_LEN];
    memset(buf, 0, sizeof buf);
    if (len > PMPRO_REPORT_LEN)
        len = PMPRO_REPORT_LEN;
    memcpy(buf + 1, data, len);

    ssize_t w = write(d->fd, buf, sizeof buf);
    if (w < 0) {
        snprintf(d->err, sizeof d->err, "write %s: %s", d->path,
                 strerror(errno));
        d->io_err = true;
        return false;
    }
    return true;
}

int pmpro_read(pmpro_dev *d, unsigned char *buf, int timeout_ms)
{
    if (d->fd < 0) {
        d->io_err = true;
        return -1;
    }

    struct pollfd pfd = {.fd = d->fd, .events = POLLIN};
    int pr = poll(&pfd, 1, timeout_ms);
    if (pr < 0) {
        if (errno == EINTR)
            return 0;
        d->io_err = true;
        return -1;
    }
    if (pr == 0)
        return 0; /* timeout */
    if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
        d->io_err = true;
        return -1;
    }

    ssize_t r = read(d->fd, buf, PMPRO_REPORT_LEN);
    if (r < 0) {
        if (errno == EAGAIN)
            return 0;
        d->io_err = true;
        return -1;
    }
    if (r == 0) {
        d->io_err = true;
        return -1;
    }
    return (int)r;
}

#endif /* _WIN32 */
