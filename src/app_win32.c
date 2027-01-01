/* app_win32.c — Native Windows GUI for the FURUI NFC PM-Pro companion.
 *
 * Dependency-free Win32 frontend (ComCtl32 v6 + RichEdit + Common Dialogs)
 * providing all 7 tabs (Device, HF · Mifare, LF · HID, Crack, Dump, Records,
 * Console), MifareClassicTool colour-coded hex views/editor, byte-level Diff
 * Tool, Key Map viewer, background worker threads, auto-read polling, and
 * persistent settings in %LOCALAPPDATA%\pmpro\settings.ini.
 *
 * Built automatically on Windows when GTK4/libadwaita are not installed (or
 * when -DPMPRO_GUI=win32 is selected).
 */
#define WIN32_LEAN_AND_MEAN
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <richedit.h>
#include <shlobj.h>

#include <ctype.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "controller.h"
#include "hidraw.h"
#include "furui.h"
#include "session.h"
#include "crack.h"
#include "hardnested_glue.h"
#include "nested.h"
#include "protocol.h"
#include "dump.h"
#include "ndef.h"

/* ---- control & message IDs --------------------------------------------- */

#define WM_APP_UIMSG    (WM_APP + 1)
#define WM_APP_OPDONE   (WM_APP + 2)
#define WM_APP_RECLOAD  (WM_APP + 3)

#define TIMER_AUTOREAD  1

enum {
    ID_TABS = 100,
    ID_CANCEL_OP,

    /* Device tab */
    ID_DEV_CONNECT = 200,
    ID_DEV_IDENTIFY,
    ID_DEV_BEEP,
    ID_DEV_FIND,
    ID_DEV_MUTE,

    /* HF tab */
    ID_HF_KEY = 300,
    ID_HF_READ,
    ID_HF_AUTOREAD,
    ID_HF_WS_SEC,
    ID_HF_WS_KEY,
    ID_HF_WS_DATA,
    ID_HF_WS_BTN,
    ID_HF_FMT_SEC,
    ID_HF_FMT_KEY,
    ID_HF_FMT_BTN,
    ID_HF_CLONE_KEY,
    ID_HF_CLONE_BTN,
    ID_HF_COPY_TAG,
    ID_HF_ERASE_TAG,
    ID_HF_FORMAT_ALL,
    ID_HF_MAGIC,
    ID_HF_SETKEY_VAL,
    ID_HF_SETPW,
    ID_HF_REMOVEPW,
    ID_HF_UID_VAL,
    ID_HF_SETUID,

    /* LF / HID tab */
    ID_LF_READ = 400,
    ID_LF_COPY,
    ID_LF_ERASE,
    ID_LF_ENTRY,
    ID_LF_WRITE,
    ID_HID_READ,
    ID_HID_ENTRY,
    ID_HID_WRITE,

    /* Crack tab */
    ID_CRK_BLOCK = 500,
    ID_CRK_KEYB,
    ID_CRK_DICT,
    ID_CRK_NESTED,
    ID_CRK_DARKSIDE,
    ID_CRK_HARDNESTED,
    ID_CRK_AUTOPWN,
    ID_CRK_LOADKEYS,
    ID_CRK_KEYMAP,
    ID_CRK_SNIFF_UID,
    ID_CRK_SNIFF_START,
    ID_CRK_SNIFF_SOLVE,

    /* Dump tab */
    ID_DMP_LOAD = 600,
    ID_DMP_SAVE,
    ID_DMP_EXPORT,
    ID_DMP_IMPKEYS,
    ID_DMP_SAVEKEYS,
    ID_DMP_KEYS2DICT,
    ID_DMP_APPLY,
    ID_DMP_RELOAD,
    ID_DMP_DIFF,

    /* Records (NDEF) tab */
    ID_REC_TYPE = 700,
    ID_REC_ADD,
    ID_REC_PREVIEW,
    ID_REC_REMOVE_LAST,
    ID_REC_CLEAR,
    ID_REC_READ,
    ID_REC_WRITE,

    /* Console tab */
    ID_CON_ENTRY = 800,
    ID_CON_SEND,

    /* Diff window */
    ID_DIFF_HIDE = 900
};

enum { K_STATUS, K_TOAST, K_INFO, K_HF, K_LFHID, K_CRACK, K_DUMP, K_CONSOLE, K_RECORDS };
enum { ST_BAD = 0, ST_OK = 1, ST_BUSY = 2 };

#define NUM_PAGES 7
#define NUM_REC_TYPES 12

typedef struct {
    HINSTANCE hinst;
    HWND hwnd;
    HWND status_lbl;
    HWND cancel_btn;
    HWND toast_lbl;
    HWND tabs;
    HWND pages[NUM_PAGES];

    HFONT font_ui;
    HFONT font_bold;
    HFONT font_mono;
    HBRUSH br_ok, br_bad, br_busy, br_panel;
    int status_mode;

    const char *richedit_cls;

    pmpro_ctrl ctrl;
    volatile LONG busy;
    bool loading;
    CRITICAL_SECTION lock;

    char **key_files;
    int n_key_files;

    /* Device tab */
    HWND info_lbl;
    HWND mute_chk;

    /* HF tab */
    HWND key_entry;
    HWND auto_chk;
    HWND ws_sector, ws_sector_ud, ws_key, ws_data;
    HWND fmt_sector, fmt_sector_ud, fmt_key;
    HWND clone_key;
    HWND setkey_entry;
    HWND uid_entry;
    HWND hf_view;

    /* LF / HID tab */
    HWND lf_entry;
    HWND hid_entry;
    HWND lfhid_view;

    /* Crack tab */
    HWND crack_block, crack_block_ud, crack_typeB;
    HWND sniff_uid_entry;
    HWND crack_view;
    char mfd_path[MAX_PATH];

    /* Dump tab */
    HWND edit_area;
    HWND dump_view;

    /* Records tab */
    HWND rec_type;
    HWND rec_groups[NUM_REC_TYPES];
    HWND rec_text_lang, rec_text_body;
    HWND rec_uri;
    HWND rec_social_site, rec_social_handle;
    HWND rec_service_site, rec_service_value;
    HWND rec_sp_uri, rec_sp_title;
    HWND rec_vc_name, rec_vc_phone, rec_vc_email, rec_vc_org, rec_vc_url, rec_vc_addr;
    HWND rec_aar;
    HWND rec_geo;
    HWND rec_mime_type, rec_mime_data;
    HWND rec_ext_type, rec_ext_data;
    HWND rec_wifi_ssid, rec_wifi_auth, rec_wifi_pass;
    HWND rec_raw_tnf, rec_raw_type, rec_raw_payload;
    HWND rec_view;
    ndef_message rec_msg;

    /* Console tab */
    HWND hex_entry;
    HWND console_view;

    bool auto_read;
    bool poll_timer_on;
} App;

typedef struct {
    App *a;
    int kind;
    int ok;
    char text[1024];
    int is_sector;
    int sector;
    uint8_t sdata[256];
    int sdlen;
} UiMsg;

typedef struct {
    App *a;
    ndef_record rec;
} RecLoad;

/* MCT colour scheme (readable on white RichEdit background) */
#define CLR_TEXT   RGB(0x1E, 0x1E, 0x1E)
#define CLR_UID    RGB(0xD4, 0x55, 0x00)   /* orange */
#define CLR_KEYA   RGB(0x1B, 0x99, 0x5B)   /* green */
#define CLR_ACS    RGB(0xC8, 0x19, 0x22)   /* red */
#define CLR_KEYB   RGB(0x1C, 0x68, 0xC8)   /* blue */
#define CLR_VALUE  RGB(0xB0, 0x7D, 0x00)   /* gold */
#define CLR_DIM    RGB(0x75, 0x75, 0x75)   /* dim notes */

/* ---- small Win32 helpers ----------------------------------------------- */

static int is_hexch(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static void get_wnd_text(HWND h, char *out, size_t cap)
{
    if (!cap) return;
    out[0] = '\0';
    if (h) GetWindowTextA(h, out, (int)cap);
}

static void set_placeholder(HWND edit, const wchar_t *cue)
{
    SendMessageW(edit, EM_SETCUEBANNER, TRUE, (LPARAM)cue);
}

static int get_spin_int(HWND ud, HWND edit, int lo, int hi)
{
    BOOL err = FALSE;
    LRESULT v = SendMessageA(ud, UDM_GETPOS32, 0, (LPARAM)&err);
    if (err) {
        char b[32];
        get_wnd_text(edit, b, sizeof b);
        v = atoi(b);
    }
    if (v < lo) v = lo;
    if (v > hi) v = hi;
    return (int)v;
}

static void add_key_file(App *a, const char *path)
{
    for (int i = 0; i < a->n_key_files; i++)
        if (_stricmp(a->key_files[i], path) == 0)
            return;
    char **nf = realloc(a->key_files, (size_t)(a->n_key_files + 1) * sizeof *nf);
    if (!nf) return;
    a->key_files = nf;
    a->key_files[a->n_key_files++] = _strdup(path);
}

/* ---- RichEdit formatting & MCT sector rendering ------------------------ */

static void rich_clear(HWND re)
{
    SetWindowTextA(re, "");
}

static void rich_append_styled(HWND re, const char *txt, COLORREF clr, bool bold, bool italic)
{
    CHARRANGE cr = { -1, -1 };
    SendMessageA(re, EM_EXSETSEL, 0, (LPARAM)&cr);

    CHARFORMAT2A cf;
    memset(&cf, 0, sizeof cf);
    cf.cbSize = sizeof cf;
    cf.dwMask = CFM_COLOR | CFM_BOLD | CFM_ITALIC | CFM_FACE | CFM_SIZE;
    cf.crTextColor = clr;
    if (bold)   cf.dwEffects |= CFE_BOLD;
    if (italic) cf.dwEffects |= CFE_ITALIC;
    snprintf(cf.szFaceName, sizeof cf.szFaceName, "Consolas");
    cf.yHeight = 190; /* 9.5 pt */

    SendMessageA(re, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    SendMessageA(re, EM_REPLACESEL, FALSE, (LPARAM)txt);
}

static void rich_scroll_end(HWND re, bool scroll)
{
    if (scroll)
        SendMessageA(re, WM_VSCROLL, SB_BOTTOM, 0);
}

static void append_view(HWND re, const char *t, bool colourise)
{
    const char *p = t;
    while (*p == ' ') p++;
    if (colourise && (p[0] == 'A' || p[0] == 'a') && p[1] == ':') {
        rich_append_styled(re, t, CLR_KEYA, false, false);
        rich_append_styled(re, "\r\n", CLR_TEXT, false, false);
        rich_scroll_end(re, true);
        return;
    }
    if (colourise && (p[0] == 'B' || p[0] == 'b') && p[1] == ':') {
        rich_append_styled(re, t, CLR_ACS, false, false);
        rich_append_styled(re, "\r\n", CLR_TEXT, false, false);
        rich_scroll_end(re, true);
        return;
    }
    rich_append_styled(re, t, CLR_TEXT, false, false);
    rich_append_styled(re, "\r\n", CLR_TEXT, false, false);
    rich_scroll_end(re, true);
}

static void append_sector(HWND re, int sec, const uint8_t *d, int n, int show_acs, bool scroll)
{
    char hdr[64];
    snprintf(hdr, sizeof hdr, "Sector: %d\r\n", sec);
    rich_append_styled(re, hdr, CLR_TEXT, true, false);

    int nblocks = n / 16;
    for (int b = 0; b < nblocks; b++) {
        const uint8_t *blk = d + b * 16;
        int is_trailer = (b == nblocks - 1);
        int is_manuf   = (sec == 0 && b == 0);

        rich_append_styled(re, "  ", CLR_TEXT, false, false);
        if (is_manuf) {
            char hex[64];
            pmpro_hex(blk, 16, hex, sizeof hex);
            rich_append_styled(re, hex, CLR_UID, true, false);
        } else if (is_trailer) {
            char ka[24], ac[16], kb[24];
            pmpro_hex(blk,      6, ka, sizeof ka);
            pmpro_hex(blk + 6,  4, ac, sizeof ac);
            pmpro_hex(blk + 10, 6, kb, sizeof kb);
            rich_append_styled(re, ka, CLR_KEYA, true, false);
            rich_append_styled(re, " ", CLR_TEXT, false, false);
            rich_append_styled(re, ac, CLR_ACS, false, false);
            rich_append_styled(re, " ", CLR_TEXT, false, false);
            rich_append_styled(re, kb, CLR_KEYB, true, false);
        } else {
            char hex[64];
            pmpro_hex(blk, 16, hex, sizeof hex);
            bool is_val = pmpro_value_block(blk, NULL, NULL) != 0;
            rich_append_styled(re, hex, is_val ? CLR_VALUE : CLR_TEXT, is_val, false);
        }
        rich_append_styled(re, "\r\n", CLR_TEXT, false, false);

        if (show_acs && is_trailer) {
            char acs[256], note[310];
            pmpro_decode_acs(blk, acs, sizeof acs);
            snprintf(note, sizeof note, "    ACs: %s\r\n", acs);
            rich_append_styled(re, note, CLR_DIM, false, true);
        } else if (show_acs && !is_manuf) {
            int32_t v; uint8_t ad;
            if (pmpro_value_block(blk, &v, &ad)) {
                char note[80];
                snprintf(note, sizeof note, "    = value %d (addr %u)\r\n", v, ad);
                rich_append_styled(re, note, CLR_DIM, false, true);
            }
        }
    }
    rich_append_styled(re, "\r\n", CLR_TEXT, false, false);
    rich_scroll_end(re, scroll);
}

/* ---- UI status & worker -> main thread marshalling --------------------- */

static void set_status(App *a, int mode, const char *text)
{
    a->status_mode = mode;
    char padded[1040];
    snprintf(padded, sizeof padded, "  %s  ", text);
    SetWindowTextA(a->status_lbl, padded);
    InvalidateRect(a->status_lbl, NULL, TRUE);
}

static void toast(App *a, const char *t)
{
    if (a->toast_lbl) {
        SetWindowTextA(a->toast_lbl, t);
        InvalidateRect(a->toast_lbl, NULL, TRUE);
    }
}

static void post(App *a, int kind, int ok, const char *fmt, ...)
{
    UiMsg *m = calloc(1, sizeof *m);
    if (!m) return;
    m->a = a; m->kind = kind; m->ok = ok;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(m->text, sizeof m->text, fmt, ap);
    va_end(ap);
    if (!PostMessageA(a->hwnd, WM_APP_UIMSG, 0, (LPARAM)m))
        free(m);
}

static void post_sector(App *a, int kind, int sector, const uint8_t *d, int n)
{
    UiMsg *m = calloc(1, sizeof *m);
    if (!m) return;
    m->a = a; m->kind = kind; m->is_sector = 1; m->sector = sector;
    if (n > 256) n = 256;
    memcpy(m->sdata, d, (size_t)n);
    m->sdlen = n;
    if (!PostMessageA(a->hwnd, WM_APP_UIMSG, 0, (LPARAM)m))
        free(m);
}

static void ui_apply(UiMsg *m)
{
    App *a = m->a;
    switch (m->kind) {
    case K_STATUS:  set_status(a, m->ok ? ST_OK : ST_BAD, m->text); break;
    case K_TOAST:   toast(a, m->text); break;
    case K_INFO:    SetWindowTextA(a->info_lbl, m->text); break;
    case K_HF:
        if (m->is_sector) append_sector(a->hf_view, m->sector, m->sdata, m->sdlen, 1, true);
        else              append_view(a->hf_view, m->text, true);
        break;
    case K_LFHID:   append_view(a->lfhid_view, m->text, false); break;
    case K_CRACK:   append_view(a->crack_view, m->text, false); break;
    case K_DUMP:
        if (m->is_sector) append_sector(a->dump_view, m->sector, m->sdata, m->sdlen, 1, true);
        else              append_view(a->dump_view, m->text, true);
        break;
    case K_CONSOLE: append_view(a->console_view, m->text, false); break;
    case K_RECORDS: append_view(a->rec_view, m->text, false); break;
    }
    free(m);
}

/* ---- controller callbacks & worker wrappers ---------------------------- */

static void cb_log(void *ctx, pmpro_log_kind kind, int ok, const char *text)
{
    post((App *)ctx, (int)kind, ok, "%s", text);
}

static void cb_sector(void *ctx, pmpro_log_kind kind, int sector,
                      const uint8_t *data, size_t len)
{
    post_sector((App *)ctx, (int)kind, sector, data, (int)len);
}

static void cb_rec_load(void *ctx, const ndef_record *rec)
{
    App *a = ctx;
    RecLoad *rl = calloc(1, sizeof *rl);
    if (rl) {
        rl->a = a;
        rl->rec = *rec;
        if (!PostMessageA(a->hwnd, WM_APP_RECLOAD, 0, (LPARAM)rl))
            free(rl);
    }
}

static pmpro_ui_cb app_cb(App *a)
{
    pmpro_ui_cb cb = { cb_log, cb_sector, cb_rec_load, a };
    return cb;
}

/* ---- worker operations ------------------------------------------------- */

typedef void (*WorkerFn)(void *arg);
typedef struct { App *a; WorkerFn fn; void *arg; } OpCtx;

static DWORD WINAPI op_trampoline(LPVOID p)
{
    OpCtx *c = p;
    c->fn(c->arg);
    PostMessageA(c->a->hwnd, WM_APP_OPDONE, 0, 0);
    free(c);
    return 0;
}

static bool start_op(App *a, WorkerFn fn, void *arg)
{
    if (InterlockedCompareExchange(&a->busy, 1, 0) != 0) {
        toast(a, "Busy — an operation is already running…");
        if (arg) free(arg);
        return false;
    }
    set_status(a, ST_BUSY, "Working…");
    furui_cancel_set(0);
    if (a->cancel_btn) {
        EnableWindow(a->cancel_btn, TRUE);
        ShowWindow(a->cancel_btn, SW_SHOW);
    }
    OpCtx *c = calloc(1, sizeof *c);
    if (!c) {
        InterlockedExchange(&a->busy, 0);
        if (arg) free(arg);
        return false;
    }
    c->a = a; c->fn = fn; c->arg = arg ? arg : a;
    HANDLE th = CreateThread(NULL, 0, op_trampoline, c, 0, NULL);
    if (!th) {
        free(c);
        if (arg && arg != a) free(arg);
        InterlockedExchange(&a->busy, 0);
        return false;
    }
    CloseHandle(th);
    return true;
}

static void confirm_write(App *a, const char *body, WorkerFn fn, void *job)
{
    int r = MessageBoxA(a->hwnd, body, "Write to card?",
                        MB_ICONWARNING | MB_OKCANCEL | MB_DEFBUTTON2);
    if (r == IDOK)
        start_op(a, fn, job);
    else if (job)
        free(job);
}

static void w_connect(void *p)
{
    App *a = p;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_connect(&a->ctrl, &cb);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
}

static void w_beep(void *p)
{
    App *a = p;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_beep(&a->ctrl, &cb);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
}

static void w_openfind(void *p)
{
    App *a = p;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_openfind(&a->ctrl, &cb);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
}

static void w_read_hf(void *p)
{
    App *a = p;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_read_hf(&a->ctrl, &cb);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
}

static DWORD WINAPI w_autoread_thread(LPVOID p)
{
    App *a = p;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_autoread(&a->ctrl, &cb);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
    return 0;
}

static void w_read_lf(void *p)
{
    App *a = p;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_read_lf(&a->ctrl, &cb);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
}

static void w_read_hid(void *p)
{
    App *a = p;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_read_hid(&a->ctrl, &cb);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
}

static void w_identify(void *p)
{
    App *a = p;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_identify(&a->ctrl, &cb);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
}

static void w_magic(void *p)
{
    App *a = p;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_magic(&a->ctrl, &cb);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
}

typedef struct { App *a; uint8_t payload[64]; int len; } RawJob;

static void w_raw(void *p)
{
    RawJob *j = p; App *a = j->a;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_raw(&a->ctrl, &cb, j->payload, (size_t)j->len);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
    free(j);
}

static void w_write_lf(void *p)
{
    RawJob *j = p; App *a = j->a;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_write_lf(&a->ctrl, &cb, j->payload, (size_t)j->len);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
    free(j);
}

typedef struct { App *a; uint8_t id[12]; } HidJob;

static void w_write_hid(void *p)
{
    HidJob *j = p; App *a = j->a;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_write_hid(&a->ctrl, &cb, j->id);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
    free(j);
}

typedef struct { App *a; uint8_t sector; uint8_t key[6]; uint8_t data[256]; int datalen; } WSJob;

static void w_write_sector(void *p)
{
    WSJob *j = p; App *a = j->a;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_write_sector(&a->ctrl, &cb, j->sector, j->key, j->data, (size_t)j->datalen);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
    free(j);
}

typedef struct { App *a; uint8_t sector; uint8_t key[6]; } FmtJob;

static void w_format(void *p)
{
    FmtJob *j = p; App *a = j->a;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_format_sector(&a->ctrl, &cb, j->sector, j->key);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
    free(j);
}

typedef struct { App *a; uint8_t key[6]; } CloneJob;

static void w_write_buffer(void *p)
{
    CloneJob *j = p; App *a = j->a;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_write_buffer(&a->ctrl, &cb, j->key);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
    free(j);
}

static void w_format_all(void *p)
{
    App *a = p;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_format_all(&a->ctrl, &cb);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
}

static void w_erase(void *p)
{
    App *a = p;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_erase_all(&a->ctrl, &cb);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
}

static void w_setkey(void *p)
{
    CloneJob *j = p; App *a = j->a;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_set_key(&a->ctrl, &cb, j->key);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
    free(j);
}

static void w_erase_lf(void *p)
{
    App *a = p;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_erase_lf(&a->ctrl, &cb);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
}

static void w_copy_lf(void *p)
{
    App *a = p;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_copy_lf(&a->ctrl, &cb);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
}

typedef struct { App *a; uint8_t ndef[NDEF_MAX_MESSAGE]; int nl; } NdefJob;

static void w_ndef_write(void *p)
{
    NdefJob *j = p; App *a = j->a;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_ndef_write(&a->ctrl, &cb, j->ndef, (size_t)j->nl);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
    free(j);
}

static void w_ndef_read(void *p)
{
    App *a = p;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_ndef_read(&a->ctrl, &cb);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
}

typedef struct { App *a; uint8_t block; uint8_t type; int mode; } CrackJob;

static void w_crack(void *p)
{
    CrackJob *j = p; App *a = j->a;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_crack(&a->ctrl, &cb, j->block, j->type, j->mode);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
    free(j);
}

static void w_autopwn(void *p)
{
    App *a = p;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_autopwn(&a->ctrl, &cb, a->mfd_path);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
}

typedef struct { App *a; uint8_t uid[4]; uint8_t key[6]; } UidJob;
static void w_set_uid(void *p)
{
    UidJob *j = p; App *a = j->a;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_set_uid(&a->ctrl, &cb, j->uid, j->key);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
    free(j);
}

typedef struct { App *a; uint8_t uid[4]; int solve; } SniffJob;
static void w_sniff(void *p)
{
    SniffJob *j = p; App *a = j->a;
    pmpro_ui_cb cb = app_cb(a);
    EnterCriticalSection(&a->lock);
    pmpro_ctrl_sniff(&a->ctrl, &cb, j->uid, j->solve != 0);
    InterlockedExchange(&a->busy, 0);
    LeaveCriticalSection(&a->lock);
    free(j);
}

/* ---- persistent settings (%LOCALAPPDATA%\pmpro\settings.ini) ----------- */

static bool settings_file_path(char *out, size_t cap)
{
    char dir[MAX_PATH] = {0};
    if (FAILED(SHGetFolderPathA(NULL, CSIDL_LOCAL_APPDATA, NULL, 0, dir)) || !dir[0]) {
        const char *env = getenv("LOCALAPPDATA");
        if (!env || !*env) env = getenv("APPDATA");
        if (!env || !*env) return false;
        snprintf(dir, sizeof dir, "%s", env);
    }
    char sub[MAX_PATH + 32];
    snprintf(sub, sizeof sub, "%s\\pmpro", dir);
    CreateDirectoryA(sub, NULL);
    int w = snprintf(out, cap, "%s\\settings.ini", sub);
    return w > 0 && (size_t)w < cap;
}

static void settings_save(App *a)
{
    if (a->loading) return;
    char path[MAX_PATH + 64];
    if (!settings_file_path(path, sizeof path)) return;

    WritePrivateProfileStringA("ui", "mute", a->ctrl.mute ? "true" : "false", path);
    if (a->key_entry) {
        char k[64];
        get_wnd_text(a->key_entry, k, sizeof k);
        WritePrivateProfileStringA("ui", "key", k, path);
    }
    if (a->hwnd && !IsIconic(a->hwnd) && !IsZoomed(a->hwnd)) {
        RECT r;
        if (GetWindowRect(a->hwnd, &r)) {
            char b[32];
            int w = r.right - r.left, h = r.bottom - r.top;
            if (w >= 1000 && h >= 560) {
                snprintf(b, sizeof b, "%d", w);
                WritePrivateProfileStringA("ui", "width", b, path);
                snprintf(b, sizeof b, "%d", h);
                WritePrivateProfileStringA("ui", "height", b, path);
            }
        }
    }
    if (a->n_key_files > 0) {
        size_t cap = 4096;
        char *joined = calloc(1, cap);
        if (joined) {
            size_t pos = 0;
            for (int i = 0; i < a->n_key_files; i++) {
                pos += (size_t)snprintf(joined + pos, cap - pos, "%s%s",
                                        i ? ";" : "", a->key_files[i]);
                if (pos + 1 >= cap) break;
            }
            WritePrivateProfileStringA("keys", "files", joined, path);
            free(joined);
        }
    }
}

static void settings_load(App *a)
{
    char path[MAX_PATH + 64];
    if (!settings_file_path(path, sizeof path)) return;
    if (GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES) return;

    a->loading = true;
    char buf[256];
    GetPrivateProfileStringA("ui", "mute", "false", buf, sizeof buf, path);
    a->ctrl.mute = (_stricmp(buf, "true") == 0 || strcmp(buf, "1") == 0);
    if (a->mute_chk)
        SendMessageA(a->mute_chk, BM_SETCHECK, a->ctrl.mute ? BST_CHECKED : BST_UNCHECKED, 0);

    GetPrivateProfileStringA("ui", "key", "", buf, sizeof buf, path);
    if (buf[0] && a->key_entry)
        SetWindowTextA(a->key_entry, buf);

    int w = (int)GetPrivateProfileIntA("ui", "width", 0, path);
    int h = (int)GetPrivateProfileIntA("ui", "height", 0, path);
    if (w >= 1020 && h >= 620 && a->hwnd)
        SetWindowPos(a->hwnd, NULL, 0, 0, w, h, SWP_NOMOVE | SWP_NOZORDER);

    char *files = calloc(1, 4096);
    if (files) {
        GetPrivateProfileStringA("keys", "files", "", files, 4096, path);
        if (files[0]) {
            int total = 0;
            char *ctx = NULL;
            for (char *tok = strtok_s(files, ";", &ctx); tok; tok = strtok_s(NULL, ";", &ctx)) {
                if (!*tok) continue;
                char err[128];
                int n = furui_keys_load(tok, err, sizeof err);
                if (n >= 0) {
                    total += n;
                    add_key_file(a, tok);
                }
            }
            if (total)
                post(a, K_CRACK, 1, "Restored %d key(s) from saved .keys files (%d in dictionary)",
                     total, furui_keys_count());
        }
        free(files);
    }
    a->loading = false;
}

/* ---- file dialogs ------------------------------------------------------ */

static bool file_dialog_open(HWND owner, const char *filter, const char *title,
                             char *out, size_t cap)
{
    out[0] = '\0';
    OPENFILENAMEA ofn;
    memset(&ofn, 0, sizeof ofn);
    ofn.lStructSize = sizeof ofn;
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = filter;
    ofn.lpstrFile = out;
    ofn.nMaxFile = (DWORD)cap;
    ofn.lpstrTitle = title;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    return GetOpenFileNameA(&ofn) != 0;
}

static bool file_dialog_save(HWND owner, const char *filter, const char *def_ext,
                             const char *initial, const char *title,
                             char *out, size_t cap)
{
    snprintf(out, cap, "%s", initial ? initial : "");
    OPENFILENAMEA ofn;
    memset(&ofn, 0, sizeof ofn);
    ofn.lStructSize = sizeof ofn;
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = filter;
    ofn.lpstrDefExt = def_ext;
    ofn.lpstrFile = out;
    ofn.nMaxFile = (DWORD)cap;
    ofn.lpstrTitle = title;
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    return GetSaveFileNameA(&ofn) != 0;
}

/* ---- Dump hex editor parse & reload ------------------------------------ */

static void editor_reload(App *a)
{
    rich_clear(a->edit_area);
    for (int i = 0; i < a->ctrl.last.n_blocks; i++) {
        uint8_t d[256];
        int n = pmpro_parse_hex(a->ctrl.last.blocks[i], d, sizeof d);
        if (n > 0)
            append_sector(a->edit_area, i, d, n, 0, false);
    }
}

static int apply_editor(App *a)
{
    int len = GetWindowTextLengthA(a->edit_area);
    if (len <= 0) return a->ctrl.last.n_blocks;
    char *txt = malloc((size_t)len + 2);
    if (!txt) return a->ctrl.last.n_blocks;
    GetWindowTextA(a->edit_area, txt, len + 1);

    /* If the editor still holds the placeholder sentence, ignore it. */
    if (strncmp(txt, "Load a dump", 11) == 0) {
        free(txt);
        return a->ctrl.last.n_blocks;
    }

    a->ctrl.last.n_blocks = 0;
    char *grp = calloc(1, (size_t)len + 2);
    size_t gpos = 0;

    char *p = txt;
    while (*p) {
        char *eol = p;
        while (*eol && *eol != '\r' && *eol != '\n') eol++;
        char saved = *eol;
        *eol = '\0';

        const char *q = p;
        while (*q == ' ' || *q == '\t') q++;
        if (is_hexch(*q)) {
            if (gpos) grp[gpos++] = ' ';
            size_t ql = strlen(q);
            memcpy(grp + gpos, q, ql);
            gpos += ql;
            grp[gpos] = '\0';
        } else if (gpos > 0) {
            uint8_t d[256];
            int n = pmpro_parse_hex(grp, d, sizeof d);
            if (n > 0) {
                char h[PMPRO_LINE];
                pmpro_hex(d, (size_t)n, h, sizeof h);
                pmpro_dump_add_block(&a->ctrl.last, h);
            }
            gpos = 0;
            grp[0] = '\0';
        }

        if (!saved) break;
        p = eol + 1;
        if (saved == '\r' && *p == '\n') p++;
    }
    if (gpos > 0) {
        uint8_t d[256];
        int n = pmpro_parse_hex(grp, d, sizeof d);
        if (n > 0) {
            char h[PMPRO_LINE];
            pmpro_hex(d, (size_t)n, h, sizeof h);
            pmpro_dump_add_block(&a->ctrl.last, h);
        }
    }

    free(grp);
    free(txt);
    a->ctrl.have_last = a->ctrl.last.n_blocks > 0;
    return a->ctrl.last.n_blocks;
}

/* ---- Diff Tool popup window -------------------------------------------- */

typedef struct {
    App *app;
    pmpro_dump A, B;
    HWND pct_lbl, hide_chk, view;
} DiffWin;

static void diff_line_re(HWND re, const char *label,
                         const uint8_t *d, int has,
                         const uint8_t *other, int other_has)
{
    rich_append_styled(re, label, CLR_TEXT, true, false);
    if (!has) {
        rich_append_styled(re, "(missing)\r\n", CLR_DIM, false, true);
        return;
    }
    for (int i = 0; i < 16; i++) {
        char hx[4];
        snprintf(hx, sizeof hx, "%02x", d[i]);
        bool diff = !other_has || d[i] != other[i];
        rich_append_styled(re, hx, diff ? CLR_ACS : CLR_TEXT, diff, false);
        if (i < 15)
            rich_append_styled(re, " ", CLR_TEXT, false, false);
    }
    rich_append_styled(re, "\r\n", CLR_TEXT, false, false);
}

static void diff_render_win(DiffWin *c, bool hide_identical)
{
    rich_clear(c->view);
    long total = 0, diff = 0;
    int nsec = c->A.n_blocks > c->B.n_blocks ? c->A.n_blocks : c->B.n_blocks;
    for (int i = 0; i < nsec; i++) {
        uint8_t ad[256], bd[256];
        int an = i < c->A.n_blocks ? pmpro_parse_hex(c->A.blocks[i], ad, sizeof ad) : 0;
        int bn = i < c->B.n_blocks ? pmpro_parse_hex(c->B.blocks[i], bd, sizeof bd) : 0;
        int nb = (an > bn ? an : bn) / 16;
        int sdiff = an != bn;
        for (int k = 0; k < nb * 16; k++) {
            int av = k < an, bv = k < bn;
            total++;
            if (av != bv || (av && bv && ad[k] != bd[k])) { diff++; sdiff = 1; }
        }
        if (hide_identical && !sdiff) continue;
        char hdr[32];
        snprintf(hdr, sizeof hdr, "Sector: %d\r\n", i);
        rich_append_styled(c->view, hdr, CLR_TEXT, true, false);
        for (int b = 0; b < nb; b++) {
            const uint8_t *ab = (b * 16 < an) ? ad + b * 16 : NULL;
            const uint8_t *bb = (b * 16 < bn) ? bd + b * 16 : NULL;
            diff_line_re(c->view, "  A: ", ab, ab != NULL, bb, bb != NULL);
            diff_line_re(c->view, "  B: ", bb, bb != NULL, ab, ab != NULL);
        }
        rich_append_styled(c->view, "\r\n", CLR_TEXT, false, false);
    }
    char lbl[64];
    snprintf(lbl, sizeof lbl, "Difference: %.2f%%", total ? 100.0 * (double)diff / (double)total : 0.0);
    SetWindowTextA(c->pct_lbl, lbl);
}

static LRESULT CALLBACK DiffWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    DiffWin *c = (DiffWin *)GetWindowLongPtrA(hwnd, GWLP_USERDATA);
    switch (msg) {
    case WM_SIZE:
        if (c && c->view) {
            int w = LOWORD(lp), h = HIWORD(lp);
            if (w > 24 && h > 95)
                MoveWindow(c->view, 12, 82, w - 24, h - 94, TRUE);
        }
        return 0;
    case WM_COMMAND:
        if (c && LOWORD(wp) == ID_DIFF_HIDE) {
            bool hide = SendMessageA(c->hide_chk, BM_GETCHECK, 0, 0) == BST_CHECKED;
            diff_render_win(c, hide);
        }
        return 0;
    case WM_DESTROY:
        free(c);
        SetWindowLongPtrA(hwnd, GWLP_USERDATA, 0);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static void open_diff_window(App *a, const pmpro_dump *B, const char *path)
{
    DiffWin *c = calloc(1, sizeof *c);
    if (!c) return;
    c->app = a;
    c->A = a->ctrl.last;
    c->B = *B;

    HWND w = CreateWindowExA(0, "PmProDiffWnd", "Diff Tool",
                             WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             CW_USEDEFAULT, CW_USEDEFAULT, 880, 680,
                             a->hwnd, NULL, a->hinst, NULL);
    SetWindowLongPtrA(w, GWLP_USERDATA, (LONG_PTR)c);

    char hdr[600];
    snprintf(hdr, sizeof hdr, "A = editor buffer (UID %s)\r\nB = %s", a->ctrl.last.uid, path);
    HWND hl = CreateWindowExA(0, "STATIC", hdr, WS_CHILD | WS_VISIBLE,
                              12, 10, 840, 36, w, NULL, a->hinst, NULL);
    SendMessageA(hl, WM_SETFONT, (WPARAM)a->font_ui, TRUE);

    c->pct_lbl = CreateWindowExA(0, "STATIC", "Difference: …", WS_CHILD | WS_VISIBLE,
                                 12, 52, 200, 22, w, NULL, a->hinst, NULL);
    SendMessageA(c->pct_lbl, WM_SETFONT, (WPARAM)a->font_bold, TRUE);

    c->hide_chk = CreateWindowExA(0, "BUTTON", "Hide identical sectors",
                                  WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                                  220, 50, 200, 24, w, (HMENU)ID_DIFF_HIDE, a->hinst, NULL);
    SendMessageA(c->hide_chk, WM_SETFONT, (WPARAM)a->font_ui, TRUE);

    c->view = CreateWindowExA(WS_EX_CLIENTEDGE, a->richedit_cls, "",
                              WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_HSCROLL |
                              ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | ES_AUTOHSCROLL,
                              12, 82, 840, 545, w, NULL, a->hinst, NULL);
    SendMessageA(c->view, WM_SETFONT, (WPARAM)a->font_mono, TRUE);

    RECT rc;
    GetClientRect(w, &rc);
    MoveWindow(c->view, 12, 82, rc.right - 24, rc.bottom - 94, TRUE);
    diff_render_win(c, false);
}

/* ---- Key Map popup window ---------------------------------------------- */

static LRESULT CALLBACK KeyMapWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_SIZE) {
        HWND re = GetWindow(hwnd, GW_CHILD);
        if (re) MoveWindow(re, 12, 12, LOWORD(lp) - 24, HIWORD(lp) - 24, TRUE);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static void open_keymap_window(App *a)
{
    if (!a->ctrl.have_last || a->ctrl.last.n_blocks == 0) {
        toast(a, "Buffer empty — read or load a card first");
        return;
    }
    HWND w = CreateWindowExA(0, "PmProKeyMapWnd", "Key map",
                             WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             CW_USEDEFAULT, CW_USEDEFAULT, 440, 560,
                             a->hwnd, NULL, a->hinst, NULL);
    RECT rc;
    GetClientRect(w, &rc);
    HWND re = CreateWindowExA(WS_EX_CLIENTEDGE, a->richedit_cls, "",
                              WS_CHILD | WS_VISIBLE | WS_VSCROLL |
                              ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
                              12, 12, rc.right - 24, rc.bottom - 24, w, NULL, a->hinst, NULL);
    SendMessageA(re, WM_SETFONT, (WPARAM)a->font_mono, TRUE);

    rich_append_styled(re, "Sector    Key A             Key B\r\n", CLR_TEXT, true, false);
    rich_append_styled(re, "------------------------------------------\r\n", CLR_DIM, false, false);

    static const uint8_t zero[6] = {0};
    for (int i = 0; i < a->ctrl.last.n_blocks; i++) {
        uint8_t d[256];
        int n = pmpro_parse_hex(a->ctrl.last.blocks[i], d, sizeof d);
        if (n < 16) continue;
        int tr = ((n / 16) - 1) * 16;
        char sec[32], ka[32], kb[32];
        snprintf(sec, sizeof sec, "  %2d      ", i);
        rich_append_styled(re, sec, CLR_TEXT, false, false);
        if (memcmp(d + tr, zero, 6)) {
            snprintf(ka, sizeof ka, "%02x%02x%02x%02x%02x%02x      ",
                     d[tr],d[tr+1],d[tr+2],d[tr+3],d[tr+4],d[tr+5]);
            rich_append_styled(re, ka, CLR_KEYA, true, false);
        } else {
            rich_append_styled(re, "—                 ", CLR_DIM, false, false);
        }
        if (memcmp(d + tr + 10, zero, 6)) {
            snprintf(kb, sizeof kb, "%02x%02x%02x%02x%02x%02x",
                     d[tr+10],d[tr+11],d[tr+12],d[tr+13],d[tr+14],d[tr+15]);
            rich_append_styled(re, kb, CLR_KEYB, true, false);
        } else {
            rich_append_styled(re, "—", CLR_DIM, false, false);
        }
        rich_append_styled(re, "\r\n", CLR_TEXT, false, false);
    }
}

/* ---- Records (NDEF) builder helpers ------------------------------------ */

static void rec_switch_group(App *a, int sel)
{
    if (sel < 0 || sel >= NUM_REC_TYPES) sel = 0;
    for (int i = 0; i < NUM_REC_TYPES; i++)
        ShowWindow(a->rec_groups[i], (i == sel) ? SW_SHOW : SW_HIDE);
}

static void rec_set_type_idx(App *a, int idx)
{
    SendMessageA(a->rec_type, CB_SETCURSEL, (WPARAM)idx, 0);
    rec_switch_group(a, idx);
}

static int rec_append_current(App *a)
{
    int sel = (int)SendMessageA(a->rec_type, CB_GETCURSEL, 0, 0);
    char b1[512], b2[1024], b3[256], b4[256], b5[256], b6[512];
    switch (sel) {
    case 0: /* Text */
        get_wnd_text(a->rec_text_lang, b1, sizeof b1);
        get_wnd_text(a->rec_text_body, b2, sizeof b2);
        return ndef_add_text(&a->rec_msg, b1[0] ? b1 : "en", b2);
    case 1: /* URI */
        get_wnd_text(a->rec_uri, b2, sizeof b2);
        if (!b2[0]) return -1;
        return ndef_add_uri(&a->rec_msg, b2);
    case 2: { /* Social */
        int si = (int)SendMessageA(a->rec_social_site, CB_GETCURSEL, 0, 0);
        if (si < 0) si = 0;
        get_wnd_text(a->rec_social_handle, b1, sizeof b1);
        if (!b1[0]) return -1;
        return ndef_add_social(&a->rec_msg, NDEF_SOCIAL[si].name, b1);
    }
    case 3: { /* Service */
        int si = (int)SendMessageA(a->rec_service_site, CB_GETCURSEL, 0, 0);
        if (si < 0) si = 0;
        get_wnd_text(a->rec_service_value, b2, sizeof b2);
        if (!b2[0]) return -1;
        return ndef_add_service(&a->rec_msg, NDEF_SERVICE[si].name, b2);
    }
    case 4: /* Smart Poster */
        get_wnd_text(a->rec_sp_uri, b2, sizeof b2);
        get_wnd_text(a->rec_sp_title, b1, sizeof b1);
        if (!b2[0]) return -1;
        return ndef_add_smartposter(&a->rec_msg, b2, b1, "en");
    case 5: { /* vCard */
        get_wnd_text(a->rec_vc_name,  b1, sizeof b1);
        get_wnd_text(a->rec_vc_phone, b3, sizeof b3);
        get_wnd_text(a->rec_vc_email, b4, sizeof b4);
        get_wnd_text(a->rec_vc_org,   b5, sizeof b5);
        get_wnd_text(a->rec_vc_url,   b2, sizeof b2);
        get_wnd_text(a->rec_vc_addr,  b6, sizeof b6);
        if (!b1[0] && !b3[0] && !b4[0]) return -1;
        ndef_vcard vc = { .name = b1, .phone = b3, .email = b4,
                          .org = b5, .url = b2, .address = b6 };
        return ndef_add_vcard(&a->rec_msg, &vc);
    }
    case 6: /* AAR */
        get_wnd_text(a->rec_aar, b1, sizeof b1);
        if (!b1[0]) return -1;
        return ndef_add_aar(&a->rec_msg, b1);
    case 7: /* Geo */
        get_wnd_text(a->rec_geo, b1, sizeof b1);
        if (!b1[0]) return -1;
        return ndef_add_geo(&a->rec_msg, b1);
    case 11: { /* Raw */
        get_wnd_text(a->rec_raw_tnf, b3, sizeof b3);
        get_wnd_text(a->rec_raw_type, b1, sizeof b1);
        get_wnd_text(a->rec_raw_payload, b2, sizeof b2);
        uint8_t type[64], pl[NDEF_MAX_PAYLOAD];
        int tl = pmpro_parse_hex(b1, type, sizeof type);
        int pn = pmpro_parse_hex(b2, pl, sizeof pl);
        if (tl < 0) tl = 0;
        if (pn < 0) pn = 0;
        return ndef_add_raw(&a->rec_msg, (uint8_t)atoi(b3), type, (size_t)tl, pl, (size_t)pn);
    }
    case 8: { /* Wi-Fi */
        static const char *const auths[] = {"wpa2psk", "wpapsk", "open"};
        int ai = (int)SendMessageA(a->rec_wifi_auth, CB_GETCURSEL, 0, 0);
        const char *auth = (ai >= 0 && ai < 3) ? auths[ai] : "wpa2psk";
        get_wnd_text(a->rec_wifi_ssid, b1, sizeof b1);
        get_wnd_text(a->rec_wifi_pass, b2, sizeof b2);
        return ndef_add_wifi(&a->rec_msg, b1, auth, b2);
    }
    case 9: /* MIME */
        get_wnd_text(a->rec_mime_type, b1, sizeof b1);
        get_wnd_text(a->rec_mime_data, b2, sizeof b2);
        if (!b1[0]) return -1;
        return ndef_add_mime(&a->rec_msg, b1, (const uint8_t *)b2, strlen(b2));
    case 10: /* External */
        get_wnd_text(a->rec_ext_type, b1, sizeof b1);
        get_wnd_text(a->rec_ext_data, b2, sizeof b2);
        if (!b1[0]) return -1;
        return ndef_add_external(&a->rec_msg, b1, (const uint8_t *)b2, strlen(b2));
    }
    return -1;
}

static void vc_unescape(const char *in, char *out, size_t cap)
{
    size_t o = 0;
    for (; in && *in && o + 1 < cap; in++) {
        if (*in == '\\' && in[1]) { in++; out[o++] = (*in == 'n' || *in == 'N') ? '\n' : *in; }
        else out[o++] = *in;
    }
    out[o] = 0;
}

static void vc_component(const char *val, int idx, char *out, size_t cap)
{
    int comp = 0; size_t o = 0; out[0] = 0;
    for (const char *p = val; *p; p++) {
        if (*p == '\\' && p[1]) {
            if (comp == idx && o + 2 < cap) { out[o++] = *p; out[o++] = p[1]; }
            p++; continue;
        }
        if (*p == ';') { if (comp == idx) break; comp++; continue; }
        if (comp == idx && o + 1 < cap) out[o++] = *p;
    }
    out[o] = 0;
}

static void vcard_field(const char *vc, const char *prop, char *out, size_t cap)
{
    out[0] = 0;
    size_t pn = strlen(prop);
    for (const char *p = vc; p && *p; ) {
        if (strncmp(p, prop, pn) == 0 && (p[pn] == ':' || p[pn] == ';')) {
            const char *c = strchr(p, ':'), *nl = strchr(p, '\n');
            if (c && (!nl || c < nl)) {
                const char *v = c + 1; size_t i = 0;
                while (v[i] && v[i] != '\r' && v[i] != '\n' && i + 1 < cap) { out[i] = v[i]; i++; }
                out[i] = 0; return;
            }
        }
        const char *nl = strchr(p, '\n');
        p = nl ? nl + 1 : NULL;
    }
}

static void rec_load_record(App *a, const ndef_record *r)
{
    if (r->tnf == NDEF_TNF_WELL_KNOWN && r->type_len == 1 && r->type[0] == 'U') {
        char uri[NDEF_MAX_PAYLOAD];
        if (ndef_uri_full(r, uri, sizeof uri) < 0) return;
        for (int i = 0; NDEF_SOCIAL[i].name; i++) {
            size_t pl = strlen(NDEF_SOCIAL[i].prefix);
            if (strncmp(uri, NDEF_SOCIAL[i].prefix, pl) == 0) {
                rec_set_type_idx(a, 2);
                SendMessageA(a->rec_social_site, CB_SETCURSEL, (WPARAM)i, 0);
                SetWindowTextA(a->rec_social_handle, uri + pl);
                return;
            }
        }
        for (int i = 0; NDEF_SERVICE[i].name; i++) {
            size_t pl = strlen(NDEF_SERVICE[i].prefix);
            if (strncmp(uri, NDEF_SERVICE[i].prefix, pl) == 0) {
                rec_set_type_idx(a, 3);
                SendMessageA(a->rec_service_site, CB_SETCURSEL, (WPARAM)i, 0);
                SetWindowTextA(a->rec_service_value, uri + pl);
                return;
            }
        }
        if (strncmp(uri, "geo:", 4) == 0) {
            rec_set_type_idx(a, 7);
            SetWindowTextA(a->rec_geo, uri + 4);
            return;
        }
        rec_set_type_idx(a, 1);
        SetWindowTextA(a->rec_uri, uri);
        return;
    }
    if (r->tnf == NDEF_TNF_WELL_KNOWN && r->type_len == 1 && r->type[0] == 'T'
        && r->payload_len >= 1) {
        size_t ll = r->payload[0] & 0x3f;
        char lang[64] = "", body[NDEF_MAX_PAYLOAD] = "";
        if (1 + ll <= r->payload_len) {
            memcpy(lang, r->payload + 1, ll); lang[ll] = 0;
            size_t bl = r->payload_len - 1 - ll;
            memcpy(body, r->payload + 1 + ll, bl); body[bl] = 0;
        }
        rec_set_type_idx(a, 0);
        SetWindowTextA(a->rec_text_lang, lang);
        SetWindowTextA(a->rec_text_body, body);
        return;
    }
    if (r->tnf == NDEF_TNF_WELL_KNOWN && r->type_len == 2 && r->type[0] == 'S' && r->type[1] == 'p') {
        ndef_message inner; char uri[NDEF_MAX_PAYLOAD] = "", title[256] = "";
        if (ndef_decode(r->payload, r->payload_len, &inner) > 0)
            for (int i = 0; i < inner.n; i++) {
                if (ndef_uri_full(&inner.rec[i], uri, sizeof uri) >= 0) continue;
                if (inner.rec[i].tnf == NDEF_TNF_WELL_KNOWN && inner.rec[i].type_len == 1
                    && inner.rec[i].type[0] == 'T' && inner.rec[i].payload_len >= 1) {
                    size_t ll = inner.rec[i].payload[0] & 0x3f, bl = inner.rec[i].payload_len - 1 - ll;
                    if (1 + ll <= inner.rec[i].payload_len && bl < sizeof title) {
                        memcpy(title, inner.rec[i].payload + 1 + ll, bl); title[bl] = 0;
                    }
                }
            }
        rec_set_type_idx(a, 4);
        SetWindowTextA(a->rec_sp_uri, uri);
        SetWindowTextA(a->rec_sp_title, title);
        return;
    }
    char ty[NDEF_MAX_TYPE + 1];
    memcpy(ty, r->type, r->type_len); ty[r->type_len] = 0;
    char body[NDEF_MAX_PAYLOAD + 1];
    size_t pn = r->payload_len < NDEF_MAX_PAYLOAD ? r->payload_len : NDEF_MAX_PAYLOAD;
    memcpy(body, r->payload, pn); body[pn] = 0;
    if (r->tnf == NDEF_TNF_MIME) {
        if (strcmp(ty, "text/vcard") == 0 || strcmp(ty, "text/x-vcard") == 0) {
            char v[256], adr[512], comp[512], addr[512];
            rec_set_type_idx(a, 5);
            vcard_field(body, "FN",    v, sizeof v); SetWindowTextA(a->rec_vc_name, v);
            vcard_field(body, "TEL",   v, sizeof v); SetWindowTextA(a->rec_vc_phone, v);
            vcard_field(body, "EMAIL", v, sizeof v); SetWindowTextA(a->rec_vc_email, v);
            vcard_field(body, "ORG",   v, sizeof v); SetWindowTextA(a->rec_vc_org, v);
            vcard_field(body, "URL",   v, sizeof v); SetWindowTextA(a->rec_vc_url, v);
            vcard_field(body, "ADR", adr, sizeof adr);
            vc_component(adr, 2, comp, sizeof comp);
            vc_unescape(comp, addr, sizeof addr);
            SetWindowTextA(a->rec_vc_addr, addr);
            return;
        }
        rec_set_type_idx(a, 9);
        SetWindowTextA(a->rec_mime_type, ty);
        SetWindowTextA(a->rec_mime_data, body);
        return;
    }
    if (r->tnf == NDEF_TNF_EXTERNAL) {
        if (strcmp(ty, "android.com:pkg") == 0) {
            rec_set_type_idx(a, 6);
            SetWindowTextA(a->rec_aar, body);
            return;
        }
        rec_set_type_idx(a, 10);
        SetWindowTextA(a->rec_ext_type, ty);
        SetWindowTextA(a->rec_ext_data, body);
        return;
    }
    char tnf[8], thex[3 * NDEF_MAX_TYPE + 1], phex[3 * 256 + 1];
    snprintf(tnf, sizeof tnf, "%u", r->tnf);
    pmpro_hex(r->type, r->type_len, thex, sizeof thex);
    pmpro_hex(r->payload, pn < 256 ? pn : 256, phex, sizeof phex);
    rec_set_type_idx(a, 11);
    SetWindowTextA(a->rec_raw_tnf, tnf);
    SetWindowTextA(a->rec_raw_type, thex);
    SetWindowTextA(a->rec_raw_payload, phex);
}

/* ---- UI creation helpers ----------------------------------------------- */

static HWND mk_label(App *a, HWND parent, const char *txt, int x, int y, int w, int h, bool bold)
{
    HWND l = CreateWindowExA(0, "STATIC", txt, WS_CHILD | WS_VISIBLE,
                             x, y, w, h, parent, NULL, a->hinst, NULL);
    SendMessageA(l, WM_SETFONT, (WPARAM)(bold ? a->font_bold : a->font_ui), TRUE);
    return l;
}

static HWND mk_btn(App *a, HWND parent, const char *txt, int id, int x, int y, int w, int h)
{
    HWND b = CreateWindowExA(0, "BUTTON", txt, WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON | WS_TABSTOP,
                             x, y, w, h, parent, (HMENU)(INT_PTR)id, a->hinst, NULL);
    SendMessageA(b, WM_SETFONT, (WPARAM)a->font_ui, TRUE);
    return b;
}

static HWND mk_chk(App *a, HWND parent, const char *txt, int id, int x, int y, int w, int h)
{
    HWND b = CreateWindowExA(0, "BUTTON", txt, WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX | WS_TABSTOP,
                             x, y, w, h, parent, (HMENU)(INT_PTR)id, a->hinst, NULL);
    SendMessageA(b, WM_SETFONT, (WPARAM)a->font_ui, TRUE);
    return b;
}

static HWND mk_edit(App *a, HWND parent, int id, int x, int y, int w, int h, const wchar_t *cue)
{
    HWND e = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "",
                             WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL | WS_TABSTOP,
                             x, y, w, h, parent, (HMENU)(INT_PTR)id, a->hinst, NULL);
    SendMessageA(e, WM_SETFONT, (WPARAM)a->font_ui, TRUE);
    if (cue) set_placeholder(e, cue);
    return e;
}

static void mk_spin(App *a, HWND parent, int id, int x, int y, int w, int h,
                    int lo, int hi, int def, HWND *out_edit, HWND *out_ud)
{
    HWND e = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "",
                             WS_CHILD | WS_VISIBLE | ES_NUMBER | ES_RIGHT | WS_TABSTOP,
                             x, y, w, h, parent, (HMENU)(INT_PTR)id, a->hinst, NULL);
    SendMessageA(e, WM_SETFONT, (WPARAM)a->font_ui, TRUE);
    HWND u = CreateWindowExA(0, UPDOWN_CLASSA, "",
                             WS_CHILD | WS_VISIBLE | UDS_ALIGNRIGHT | UDS_SETBUDDYINT | UDS_ARROWKEYS,
                             0, 0, 0, 0, parent, NULL, a->hinst, NULL);
    SendMessageA(u, UDM_SETBUDDY, (WPARAM)e, 0);
    SendMessageA(u, UDM_SETRANGE32, (WPARAM)lo, (LPARAM)hi);
    SendMessageA(u, UDM_SETPOS32, 0, (LPARAM)def);
    *out_edit = e;
    *out_ud = u;
}

static HWND mk_richedit(App *a, HWND parent, int x, int y, int w, int h,
                        bool editable, const char *intro)
{
    DWORD style = WS_CHILD | WS_VISIBLE | WS_VSCROLL |
                  ES_MULTILINE | ES_AUTOVSCROLL | WS_TABSTOP;
    if (!editable) style |= ES_READONLY;
    HWND re = CreateWindowExA(WS_EX_CLIENTEDGE, a->richedit_cls, "",
                              style, x, y, w, h, parent, NULL, a->hinst, NULL);
    SendMessageA(re, WM_SETFONT, (WPARAM)a->font_mono, TRUE);
    SendMessageA(re, EM_EXLIMITTEXT, 0, (LPARAM)(4 * 1024 * 1024));
    if (intro && *intro)
        rich_append_styled(re, intro, CLR_TEXT, false, false);
    return re;
}

/* Child panel class that forwards WM_COMMAND / WM_NOTIFY to its parent */
static LRESULT CALLBACK PanelWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_COMMAND:
    case WM_NOTIFY:
        return SendMessageA(GetParent(hwnd), msg, wp, lp);
    case WM_CTLCOLORSTATIC: {
        HDC hdc = (HDC)wp;
        SetBkMode(hdc, TRANSPARENT);
        return (LRESULT)GetSysColorBrush(COLOR_WINDOW);
    }
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

/* Subclass Console hex entry so pressing Enter triggers Send */
static WNDPROC orig_con_edit_proc;
static LRESULT CALLBACK ConEditSubProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_KEYDOWN && wp == VK_RETURN) {
        HWND panel = GetParent(hwnd);
        if (panel)
            SendMessageA(GetParent(panel), WM_COMMAND, MAKEWPARAM(ID_CON_SEND, BN_CLICKED), 0);
        return 0;
    }
    if (msg == WM_CHAR && wp == '\r')
        return 0;
    return CallWindowProcA(orig_con_edit_proc, hwnd, msg, wp, lp);
}

/* ---- build the 7 tab pages --------------------------------------------- */

static void build_page_device(App *a, HWND p)
{
    mk_btn(a, p, "Connect",      ID_DEV_CONNECT,  12, 12, 105, 30);
    mk_btn(a, p, "Identify tag", ID_DEV_IDENTIFY, 125, 12, 115, 30);
    mk_btn(a, p, "Beep",         ID_DEV_BEEP,     248, 12, 85,  30);
    mk_btn(a, p, "Find / scan",  ID_DEV_FIND,     341, 12, 105, 30);
    a->mute_chk = mk_chk(a, p, "Mute beeps", ID_DEV_MUTE, 460, 15, 120, 24);

    a->info_lbl = mk_label(a, p,
        "Not connected. Click Connect to identify the FR-RATEL and run the RC4 handshake.",
        12, 56, 960, 40, true);

    mk_label(a, p,
        "Quick start:\r\n"
        "  • HF · Mifare: read a 13.56 MHz card, write/format sectors, clone to a blank, magic-card test.\r\n"
        "  • LF · HID: read/write 125 kHz EM4100/T5577 and HID prox cards.\r\n"
        "  • Crack: recover Mifare keys (dictionary / nested / darkside / hardnested) and autopwn -> .mfd.\r\n"
        "  • Dump: load/save/export (.pmdump or raw .mfd), edit bytes in the hex editor, diff two dumps.\r\n"
        "  • Records: build, preview, write, and read NDEF records (Text, URL, Social, vCard, AAR, …) on Classic cards.\r\n"
        "  • Console: send raw protocol payloads and inspect decrypted replies.\r\n\r\n"
        "Windows notes:\r\n"
        "  • Uses Windows' built-in HID driver directly — no Zadig/WinUSB driver or admin permissions needed.\r\n"
        "  • Settings and imported .keys dictionaries persist in %LOCALAPPDATA%\\pmpro\\settings.ini.\r\n\r\n"
        "Use only on cards and systems you own or are explicitly authorized to test.",
        12, 108, 960, 320, false);
}

static void build_page_hf(App *a, HWND p)
{
    int y = 8;
    mk_label(a, p, "Read Mifare card", 12, y, 220, 18, true); y += 22;
    mk_label(a, p, "Key A", 12, y + 4, 46, 20, false);
    a->key_entry = mk_edit(a, p, ID_HF_KEY, 62, y, 260, 26, L"FF FF FF FF FF FF (default)");
    mk_btn(a, p, "Read HF", ID_HF_READ, 330, y - 1, 100, 28);
    a->auto_chk = mk_chk(a, p, "Auto-read", ID_HF_AUTOREAD, 442, y + 1, 105, 24);
    y += 34;

    mk_label(a, p, "Write / Format sector", 12, y, 240, 18, true); y += 22;
    mk_label(a, p, "Sector", 12, y + 4, 46, 20, false);
    mk_spin(a, p, ID_HF_WS_SEC, 62, y, 68, 26, 0, 39, 0, &a->ws_sector, &a->ws_sector_ud);
    a->ws_key  = mk_edit(a, p, ID_HF_WS_KEY,  138, y, 185, 26, L"key A: FF FF FF FF FF FF");
    a->ws_data = mk_edit(a, p, ID_HF_WS_DATA, 331, y, 360, 26, L"sector data hex (up to 64 bytes)");
    mk_btn(a, p, "Write sector", ID_HF_WS_BTN, 700, y - 1, 110, 28);
    y += 32;

    mk_label(a, p, "Format", 12, y + 4, 46, 20, false);
    mk_spin(a, p, ID_HF_FMT_SEC, 62, y, 68, 26, 0, 39, 0, &a->fmt_sector, &a->fmt_sector_ud);
    a->fmt_key = mk_edit(a, p, ID_HF_FMT_KEY, 138, y, 185, 26, L"key A: FF FF FF FF FF FF");
    mk_btn(a, p, "Format sector", ID_HF_FMT_BTN, 331, y - 1, 115, 28);

    mk_label(a, p, "Clone blank key A", 465, y + 4, 115, 20, false);
    a->clone_key = mk_edit(a, p, ID_HF_CLONE_KEY, 582, y, 175, 26, L"FF FF FF FF FF FF");
    mk_btn(a, p, "Write buffer -> card", ID_HF_CLONE_BTN, 765, y - 1, 150, 28);
    y += 34;

    mk_label(a, p, "Tag operations (whole card)", 12, y, 240, 18, true); y += 22;
    mk_btn(a, p, "Copy tag",      ID_HF_COPY_TAG,   12,  y - 1, 95,  28);
    mk_btn(a, p, "Erase tag",     ID_HF_ERASE_TAG,  114, y - 1, 95,  28);
    mk_btn(a, p, "Format memory", ID_HF_FORMAT_ALL, 216, y - 1, 115, 28);
    mk_btn(a, p, "Magic test",    ID_HF_MAGIC,      338, y - 1, 98,  28);
    mk_label(a, p, "New key", 450, y + 4, 56, 20, false);
    a->setkey_entry = mk_edit(a, p, ID_HF_SETKEY_VAL, 510, y, 170, 26, L"e.g. A0A1A2A3A4A5");
    mk_btn(a, p, "Set password",    ID_HF_SETPW,    688, y - 1, 110, 28);
    mk_btn(a, p, "Remove password", ID_HF_REMOVEPW, 804, y - 1, 125, 28);
    y += 32;

    mk_label(a, p, "New UID", 12, y + 4, 58, 20, false);
    a->uid_entry = mk_edit(a, p, ID_HF_UID_VAL, 74, y, 240, 26, L"4-byte UID hex, e.g. DE AD BE EF");
    mk_btn(a, p, "Set UID (magic)", ID_HF_SETUID, 322, y - 1, 125, 28);
    y += 34;

    a->hf_view = mk_richedit(a, p, 12, y, 940, 330, false,
                             "Place a Mifare card on the reader and click Read HF.\r\n");
}

static void build_page_lfhid(App *a, HWND p)
{
    int y = 10;
    mk_label(a, p, "LF 125 kHz (EM4100 / T5577 / EM4305)", 12, y, 340, 20, true); y += 24;
    mk_btn(a, p, "Read LF",  ID_LF_READ,  12,  y, 95, 28);
    mk_btn(a, p, "Copy LF",  ID_LF_COPY,  115, y, 95, 28);
    mk_btn(a, p, "Erase LF", ID_LF_ERASE, 218, y, 95, 28);
    y += 36;
    mk_label(a, p, "Write LF (6 hex bytes: freq id0 id1 id2 id3 plant — or leave empty after Copy LF):",
             12, y, 620, 20, false);
    y += 22;
    a->lf_entry = mk_edit(a, p, ID_LF_ENTRY, 12, y, 320, 26, L"00 12 34 56 78 00");
    mk_btn(a, p, "Write LF card", ID_LF_WRITE, 340, y - 1, 120, 28);
    y += 40;

    mk_label(a, p, "HID Prox", 12, y, 200, 20, true); y += 24;
    mk_btn(a, p, "Read HID", ID_HID_READ, 12, y - 1, 95, 28);
    a->hid_entry = mk_edit(a, p, ID_HID_ENTRY, 118, y, 360, 26, L"12-byte card id in hex, e.g. 00 00 ...");
    mk_btn(a, p, "Write HID card", ID_HID_WRITE, 486, y - 1, 125, 28);
    y += 38;

    a->lfhid_view = mk_richedit(a, p, 12, y, 940, 380, false,
                                "Read/write 125 kHz and HID prox cards here.\r\n");
}

static void build_page_crack(App *a, HWND p)
{
    int y = 12;
    mk_label(a, p, "Block", 12, y + 4, 42, 20, false);
    mk_spin(a, p, ID_CRK_BLOCK, 56, y, 74, 26, 0, 255, 4, &a->crack_block, &a->crack_block_ud);
    a->crack_typeB = mk_chk(a, p, "Key B", ID_CRK_KEYB, 140, y + 1, 68, 24);
    mk_btn(a, p, "Dictionary", ID_CRK_DICT,       214, y - 1, 98,  28);
    mk_btn(a, p, "Nested",     ID_CRK_NESTED,     318, y - 1, 90,  28);
    mk_btn(a, p, "Darkside",   ID_CRK_DARKSIDE,   414, y - 1, 90,  28);
    mk_btn(a, p, "Hardnested", ID_CRK_HARDNESTED, 510, y - 1, 102, 28);
    y += 38;

    mk_label(a, p, "Whole card:", 12, y + 5, 82, 20, true);
    mk_btn(a, p, "Autopwn -> .mfd", ID_CRK_AUTOPWN,  98,  y, 135, 28);
    mk_btn(a, p, "Load keys…",      ID_CRK_LOADKEYS, 241, y, 105, 28);
    mk_btn(a, p, "Key map",         ID_CRK_KEYMAP,   354, y, 95,  28);
    y += 36;

    mk_label(a, p, "Reader sniff:", 12, y + 5, 92, 20, true);
    a->sniff_uid_entry = mk_edit(a, p, ID_CRK_SNIFF_UID, 108, y + 1, 220, 26, L"4-byte UID hex, e.g. 73 9E 70 62");
    mk_btn(a, p, "Sniff start", ID_CRK_SNIFF_START, 336, y, 95, 28);
    mk_btn(a, p, "Sniff solve", ID_CRK_SNIFF_SOLVE, 439, y, 98, 28);
    y += 36;

    a->crack_view = mk_richedit(a, p, 12, y, 940, 444, false,
        "Mifare key recovery:\r\n"
        "  • Dictionary — try common/default keys against the block (cmd 13).\r\n"
        "  • Nested — auto-find a foothold key, recover the target (Crypto-1, ~10-30 s).\r\n"
        "  • Darkside — collect nonces (cmd 15), solve + confirm (vulnerable cards only).\r\n"
        "  • Hardnested — foothold + SIMD hardnested solver.\r\n"
        "  • Autopwn -> .mfd — recover every sector key and dump the whole card.\r\n"
        "  • Load keys… — add a MifareClassicTool .keys dictionary file.\r\n\r\n");
}

static void build_page_dump(App *a, HWND p)
{
    int y = 10;
    mk_label(a, p, "Dump:", 12, y + 5, 48, 20, true);
    mk_btn(a, p, "Load…",          ID_DMP_LOAD,     64,  y, 85,  28);
    mk_btn(a, p, "Save .pmdump…",  ID_DMP_SAVE,     155, y, 118, 28);
    mk_btn(a, p, "Export .mfd…",   ID_DMP_EXPORT,   279, y, 110, 28);

    mk_label(a, p, "Keys:", 410, y + 5, 42, 20, true);
    mk_btn(a, p, "Import .keys…", ID_DMP_IMPKEYS,   456, y, 110, 28);
    mk_btn(a, p, "Save .keys…",   ID_DMP_SAVEKEYS,  572, y, 102, 28);
    mk_btn(a, p, "Keys -> dict",  ID_DMP_KEYS2DICT, 680, y, 102, 28);
    y += 36;

    mk_label(a, p, "Hex editor (16 bytes per line, blank line between sectors):", 12, y + 5, 400, 20, true);
    mk_btn(a, p, "Apply edits",        ID_DMP_APPLY,  420, y, 105, 28);
    mk_btn(a, p, "Reload from buffer", ID_DMP_RELOAD, 531, y, 145, 28);
    mk_btn(a, p, "Diff vs file…",      ID_DMP_DIFF,   682, y, 115, 28);
    y += 34;

    a->edit_area = mk_richedit(a, p, 12, y, 940, 340, true,
        "Load a dump, or read a card then \"Reload from buffer\", to edit here.\r\n");
    a->dump_view = mk_richedit(a, p, 12, y + 348, 940, 120, false, "");
}

static HWND mk_rec_subpanel(App *a, HWND parent)
{
    HWND g = CreateWindowExA(0, "PmProPanel", "", WS_CHILD,
                             12, 66, 940, 118, parent, NULL, a->hinst, NULL);
    return g;
}

static HWND mk_combo(App *a, HWND parent, int id, int x, int y, int w, int h)
{
    HWND cb = CreateWindowExA(0, "COMBOBOX", "",
                              WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP,
                              x, y, w, h, parent, (HMENU)(INT_PTR)id, a->hinst, NULL);
    SendMessageA(cb, WM_SETFONT, (WPARAM)a->font_ui, TRUE);
    return cb;
}

static void build_page_records(App *a, HWND p)
{
    ndef_msg_init(&a->rec_msg);
    mk_label(a, p, "Build an NDEF record", 12, 8, 220, 18, true);
    mk_label(a, p, "Type", 12, 36, 48, 20, false);

    a->rec_type = mk_combo(a, p, ID_REC_TYPE, 64, 32, 320, 260);
    static const char *const types[NUM_REC_TYPES] = {
        "Text", "URL / URI", "Social media", "Review / app link",
        "Smart Poster (URL + title)", "Contact (vCard)", "Android App (AAR)",
        "Geo location", "Wi-Fi network", "MIME (custom)", "External (custom)", "Raw record"
    };
    for (int i = 0; i < NUM_REC_TYPES; i++) {
        SendMessageA(a->rec_type, CB_ADDSTRING, 0, (LPARAM)types[i]);
        a->rec_groups[i] = mk_rec_subpanel(a, p);
    }
    SendMessageA(a->rec_type, CB_SETCURSEL, 0, 0);

    /* 0: Text */
    HWND g = a->rec_groups[0];
    mk_label(a, g, "Language", 0, 4, 72, 20, false);
    a->rec_text_lang = mk_edit(a, g, 0, 78, 0, 90, 26, L"en");
    SetWindowTextA(a->rec_text_lang, "en");
    mk_label(a, g, "Text", 0, 38, 72, 20, false);
    a->rec_text_body = mk_edit(a, g, 0, 78, 34, 620, 26, L"Hello from NFC");

    /* 1: URI */
    g = a->rec_groups[1];
    mk_label(a, g, "URI", 0, 4, 72, 20, false);
    a->rec_uri = mk_edit(a, g, 0, 78, 0, 620, 26, L"https://example.com  |  tel:+1...  |  mailto:a@b.com");
    mk_label(a, g, "Common schemes (https://, tel:, mailto:, ...) are abbreviated to 1 byte automatically.",
             78, 34, 640, 20, false);

    /* 2: Social */
    g = a->rec_groups[2];
    mk_label(a, g, "Platform", 0, 4, 72, 20, false);
    a->rec_social_site = mk_combo(a, g, 0, 78, 0, 260, 260);
    for (int i = 0; NDEF_SOCIAL[i].name; i++)
        SendMessageA(a->rec_social_site, CB_ADDSTRING, 0, (LPARAM)NDEF_SOCIAL[i].name);
    SendMessageA(a->rec_social_site, CB_SETCURSEL, 0, 0);
    mk_label(a, g, "Handle", 0, 38, 72, 20, false);
    a->rec_social_handle = mk_edit(a, g, 0, 78, 34, 420, 26, L"username (or phone for WhatsApp)");

    /* 3: Service */
    g = a->rec_groups[3];
    mk_label(a, g, "Service", 0, 4, 72, 20, false);
    a->rec_service_site = mk_combo(a, g, 0, 78, 0, 260, 260);
    for (int i = 0; NDEF_SERVICE[i].name; i++)
        SendMessageA(a->rec_service_site, CB_ADDSTRING, 0, (LPARAM)NDEF_SERVICE[i].name);
    SendMessageA(a->rec_service_site, CB_SETCURSEL, 0, 0);
    mk_label(a, g, "ID / URL", 0, 38, 72, 20, false);
    a->rec_service_value = mk_edit(a, g, 0, 78, 34, 560, 26, L"Place ID, package, username, or full https:// link");

    /* 4: Smart Poster */
    g = a->rec_groups[4];
    mk_label(a, g, "URL", 0, 4, 72, 20, false);
    a->rec_sp_uri = mk_edit(a, g, 0, 78, 0, 560, 26, L"https://example.com");
    mk_label(a, g, "Title", 0, 38, 72, 20, false);
    a->rec_sp_title = mk_edit(a, g, 0, 78, 34, 560, 26, L"Label shown with the link");

    /* 5: vCard (2 columns x 3 rows) */
    g = a->rec_groups[5];
    mk_label(a, g, "Name",    0,   4,  62, 20, false);
    a->rec_vc_name  = mk_edit(a, g, 0, 64,  0,  320, 26, L"Ada Lovelace");
    mk_label(a, g, "Phone",   400, 4,  62, 20, false);
    a->rec_vc_phone = mk_edit(a, g, 0, 464, 0,  320, 26, L"+1 555 1234");
    mk_label(a, g, "Email",   0,   36, 62, 20, false);
    a->rec_vc_email = mk_edit(a, g, 0, 64,  32, 320, 26, L"ada@example.io");
    mk_label(a, g, "Org",     400, 36, 62, 20, false);
    a->rec_vc_org   = mk_edit(a, g, 0, 464, 32, 320, 26, L"Analytical Engines");
    mk_label(a, g, "URL",     0,   68, 62, 20, false);
    a->rec_vc_url   = mk_edit(a, g, 0, 64,  64, 320, 26, L"https://example.io");
    mk_label(a, g, "Address", 400, 68, 62, 20, false);
    a->rec_vc_addr  = mk_edit(a, g, 0, 464, 64, 320, 26, L"Street, City");

    /* 6: AAR */
    g = a->rec_groups[6];
    mk_label(a, g, "Package", 0, 4, 72, 20, false);
    a->rec_aar = mk_edit(a, g, 0, 78, 0, 420, 26, L"com.example.app");

    /* 7: Geo */
    g = a->rec_groups[7];
    mk_label(a, g, "Lat,Lon", 0, 4, 72, 20, false);
    a->rec_geo = mk_edit(a, g, 0, 78, 0, 320, 26, L"59.9139,10.7522");

    /* 8: Wi-Fi */
    g = a->rec_groups[8];
    mk_label(a, g, "SSID", 0, 4, 72, 20, false);
    a->rec_wifi_ssid = mk_edit(a, g, 0, 78, 0, 320, 26, L"MyWiFiNetwork");
    mk_label(a, g, "Auth", 410, 4, 42, 20, false);
    a->rec_wifi_auth = mk_combo(a, g, 0, 456, 0, 200, 180);
    SendMessageA(a->rec_wifi_auth, CB_ADDSTRING, 0, (LPARAM)"WPA2-PSK (AES)");
    SendMessageA(a->rec_wifi_auth, CB_ADDSTRING, 0, (LPARAM)"WPA-PSK (TKIP)");
    SendMessageA(a->rec_wifi_auth, CB_ADDSTRING, 0, (LPARAM)"Open (no password)");
    SendMessageA(a->rec_wifi_auth, CB_SETCURSEL, 0, 0);
    mk_label(a, g, "Password", 0, 38, 72, 20, false);
    a->rec_wifi_pass = mk_edit(a, g, 0, 78, 34, 420, 26, L"passphrase (empty if Open)");

    /* 9: MIME */
    g = a->rec_groups[9];
    mk_label(a, g, "MIME type", 0, 4, 72, 20, false);
    a->rec_mime_type = mk_edit(a, g, 0, 78, 0, 320, 26, L"application/json");
    mk_label(a, g, "Data", 0, 38, 72, 20, false);
    a->rec_mime_data = mk_edit(a, g, 0, 78, 34, 560, 26, L"{\"k\":1}");

    /* 10: External */
    g = a->rec_groups[10];
    mk_label(a, g, "Type", 0, 4, 72, 20, false);
    a->rec_ext_type = mk_edit(a, g, 0, 78, 0, 320, 26, L"example.com:myrec");
    mk_label(a, g, "Data", 0, 38, 72, 20, false);
    a->rec_ext_data = mk_edit(a, g, 0, 78, 34, 560, 26, L"payload text");

    /* 11: Raw */
    g = a->rec_groups[11];
    mk_label(a, g, "TNF", 0, 4, 72, 20, false);
    a->rec_raw_tnf = mk_edit(a, g, 0, 78, 0, 120, 26, L"1 (well-known)");
    mk_label(a, g, "Type hex", 216, 4, 70, 20, false);
    a->rec_raw_type = mk_edit(a, g, 0, 288, 0, 220, 26, L"55");
    mk_label(a, g, "Payload", 0, 38, 72, 20, false);
    a->rec_raw_payload = mk_edit(a, g, 0, 78, 34, 560, 26, L"04 65 78 ...");

    rec_switch_group(a, 0);

    int y = 188;
    mk_btn(a, p, "Add record",    ID_REC_ADD,         12,  y, 105, 28);
    mk_btn(a, p, "Preview",       ID_REC_PREVIEW,     125, y, 90,  28);
    mk_btn(a, p, "Remove last",   ID_REC_REMOVE_LAST, 223, y, 100, 28);
    mk_btn(a, p, "Clear",         ID_REC_CLEAR,       331, y, 80,  28);
    mk_label(a, p, "Card:", 435, y + 5, 45, 20, true);
    mk_btn(a, p, "Read records",  ID_REC_READ,        484, y, 115, 28);
    mk_btn(a, p, "Write to card", ID_REC_WRITE,       607, y, 115, 28);
    y += 36;

    a->rec_view = mk_richedit(a, p, 12, y, 940, 340, false,
        "Build a record (pick a type, fill the fields, Add record), then Write to card.\r\n"
        "Read records parses an NDEF-formatted card back into a list and loads record [0] for editing.\r\n\r\n");
}

static void build_page_console(App *a, HWND p)
{
    a->console_view = mk_richedit(a, p, 12, 12, 940, 480, false,
        "Raw protocol console. Enter a command PAYLOAD in hex (the app adds framing, "
        "CRC16 and RC4). Response is shown decrypted.\r\n"
        "Examples:  06 (identify)   09 01 02 (beep)   21 (read HF)\r\n\r\n");
    a->hex_entry = mk_edit(a, p, ID_CON_ENTRY, 12, 502, 820, 28, L"payload hex, e.g. 21");
    orig_con_edit_proc = (WNDPROC)SetWindowLongPtrA(a->hex_entry, GWLP_WNDPROC, (LONG_PTR)ConEditSubProc);
    mk_btn(a, p, "Send", ID_CON_SEND, 840, 501, 112, 30);
}

/* ---- layout & resize --------------------------------------------------- */

static void layout_main(App *a, int cw, int ch)
{
    if (!a->tabs || cw < 100 || ch < 100) return;

    MoveWindow(a->status_lbl, 12, 8, 290, 26, TRUE);
    if (a->cancel_btn)
        MoveWindow(a->cancel_btn, 310, 7, 78, 28, TRUE);
    MoveWindow(a->toast_lbl,  398, 11, cw - 410, 22, TRUE);
    MoveWindow(a->tabs, 8, 42, cw - 16, ch - 50, TRUE);

    RECT tr = { 8, 42, cw - 8, ch - 8 };
    TabCtrl_AdjustRect(a->tabs, FALSE, &tr);
    int pw = tr.right - tr.left;
    int ph = tr.bottom - tr.top;

    for (int i = 0; i < NUM_PAGES; i++)
        if (a->pages[i])
            MoveWindow(a->pages[i], tr.left, tr.top, pw, ph, TRUE);

    /* Stretch log/editor RichEdit views to fill each tab panel */
    if (a->hf_view && ph > 210)
        MoveWindow(a->hf_view, 12, 200, pw - 24, ph - 210, TRUE);
    if (a->lfhid_view && ph > 200)
        MoveWindow(a->lfhid_view, 12, 194, pw - 24, ph - 204, TRUE);
    if (a->crack_view && ph > 135)
        MoveWindow(a->crack_view, 12, 122, pw - 24, ph - 132, TRUE);
    if (a->edit_area && a->dump_view && ph > 240) {
        int avail = ph - 90;
        int log_h = avail / 4;
        if (log_h < 95) log_h = 95;
        if (log_h > 160) log_h = 160;
        int ed_h = avail - log_h - 8;
        MoveWindow(a->edit_area, 12, 80, pw - 24, ed_h, TRUE);
        MoveWindow(a->dump_view, 12, 80 + ed_h + 8, pw - 24, log_h, TRUE);
    }
    if (a->rec_view && ph > 240)
        MoveWindow(a->rec_view, 12, 224, pw - 24, ph - 234, TRUE);
    if (a->console_view && a->hex_entry && ph > 100) {
        MoveWindow(a->console_view, 12, 12, pw - 24, ph - 56, TRUE);
        MoveWindow(a->hex_entry, 12, ph - 38, pw - 140, 28, TRUE);
        HWND send_btn = GetDlgItem(a->pages[6], ID_CON_SEND);
        if (send_btn) MoveWindow(send_btn, pw - 120, ph - 39, 108, 30, TRUE);
    }
}

static void show_tab(App *a, int sel)
{
    if (sel < 0 || sel >= NUM_PAGES) sel = 0;
    for (int i = 0; i < NUM_PAGES; i++)
        ShowWindow(a->pages[i], (i == sel) ? SW_SHOW : SW_HIDE);
}

/* ---- button & command handlers ----------------------------------------- */

static void do_read_hf(App *a)
{
    char t[64];
    get_wnd_text(a->key_entry, t, sizeof t);
    uint8_t k[6];
    if (pmpro_parse_hex(t, k, sizeof k) == 6)
        memcpy(a->ctrl.cur_key, k, 6);
    else
        memset(a->ctrl.cur_key, 0xFF, 6);
    start_op(a, w_read_hf, NULL);
}

static void do_load_keys(App *a)
{
    if (InterlockedCompareExchange(&a->busy, 0, 0)) { toast(a, "Busy…"); return; }
    char path[MAX_PATH];
    if (!file_dialog_open(a->hwnd,
            "Key Dictionaries (*.keys)\0*.keys\0All Files (*.*)\0*.*\0",
            "Load .keys Dictionary", path, sizeof path))
        return;
    char err[128];
    int n = furui_keys_load(path, err, sizeof err);
    if (n >= 0) {
        add_key_file(a, path);
        settings_save(a);
        post(a, K_CRACK, 1, "Loaded %d key(s) from %s — %d in dictionary now",
             n, path, furui_keys_count());
        toast(a, "Loaded keys into dictionary");
    } else {
        toast(a, err);
    }
}

static void handle_command(App *a, int id, int code)
{
    switch (id) {
    case ID_CANCEL_OP:
        furui_cancel_set(1);
        if (a->cancel_btn) EnableWindow(a->cancel_btn, FALSE);
        toast(a, "Cancelling…");
        break;

    /* Device */
    case ID_DEV_CONNECT:  start_op(a, w_connect, NULL); break;
    case ID_DEV_IDENTIFY: start_op(a, w_identify, NULL); break;
    case ID_DEV_BEEP:     start_op(a, w_beep, NULL); break;
    case ID_DEV_FIND:     start_op(a, w_openfind, NULL); break;
    case ID_DEV_MUTE:
        a->ctrl.mute = SendMessageA(a->mute_chk, BM_GETCHECK, 0, 0) == BST_CHECKED;
        settings_save(a);
        break;

    /* HF */
    case ID_HF_READ: do_read_hf(a); break;
    case ID_HF_AUTOREAD:
        a->auto_read = SendMessageA(a->auto_chk, BM_GETCHECK, 0, 0) == BST_CHECKED;
        if (a->auto_read && !a->poll_timer_on) {
            SetTimer(a->hwnd, TIMER_AUTOREAD, 1500, NULL);
            a->poll_timer_on = true;
        } else if (!a->auto_read && a->poll_timer_on) {
            KillTimer(a->hwnd, TIMER_AUTOREAD);
            a->poll_timer_on = false;
        }
        break;
    case ID_HF_WS_BTN: {
        WSJob *j = calloc(1, sizeof *j);
        if (!j) break;
        j->a = a;
        j->sector = (uint8_t)get_spin_int(a->ws_sector_ud, a->ws_sector, 0, 39);
        char kt[64], dt[256];
        get_wnd_text(a->ws_key, kt, sizeof kt);
        if (pmpro_parse_hex(kt, j->key, 6) != 6) memset(j->key, 0xFF, 6);
        get_wnd_text(a->ws_data, dt, sizeof dt);
        int dl = pmpro_parse_hex(dt, j->data, sizeof j->data);
        if (dl <= 0) { free(j); toast(a, "Enter sector data hex"); break; }
        if ((size_t)dl == furui_sector_bytes(j->sector)) {
            char why[256];
            if (!pmpro_valid_access_bits(j->data + dl - 16, why, sizeof why)) {
                free(j); toast(a, why); break;
            }
        }
        j->datalen = dl;
        char msg[96];
        snprintf(msg, sizeof msg, "Overwrite sector %d on the card?", j->sector);
        confirm_write(a, msg, w_write_sector, j);
        break;
    }
    case ID_HF_FMT_BTN: {
        FmtJob *j = calloc(1, sizeof *j);
        if (!j) break;
        j->a = a;
        j->sector = (uint8_t)get_spin_int(a->fmt_sector_ud, a->fmt_sector, 0, 39);
        char kt[64];
        get_wnd_text(a->fmt_key, kt, sizeof kt);
        if (pmpro_parse_hex(kt, j->key, 6) != 6) memset(j->key, 0xFF, 6);
        char msg[96];
        snprintf(msg, sizeof msg, "Format (erase) sector %d to defaults?", j->sector);
        confirm_write(a, msg, w_format, j);
        break;
    }
    case ID_HF_CLONE_BTN: {
        CloneJob *j = calloc(1, sizeof *j);
        if (!j) break;
        j->a = a;
        char kt[64];
        get_wnd_text(a->clone_key, kt, sizeof kt);
        if (pmpro_parse_hex(kt, j->key, 6) != 6) memset(j->key, 0xFF, 6);
        confirm_write(a, "Write the buffer to the card? This overwrites its sectors.",
                      w_write_buffer, j);
        break;
    }
    case ID_HF_COPY_TAG:
        toast(a, "Reading source -> buffer. Then swap to a blank and use \"Write buffer -> card\".");
        do_read_hf(a);
        break;
    case ID_HF_ERASE_TAG:
        confirm_write(a, "Erase ALL data blocks on the card (keys kept)?", w_erase, NULL);
        break;
    case ID_HF_FORMAT_ALL:
        confirm_write(a, "Factory-reset ALL sectors — default key FFFFFFFFFFFF and zeroed data?",
                      w_format_all, NULL);
        break;
    case ID_HF_MAGIC:
        confirm_write(a, "Run the magic-card test? It writes block 0 of the card "
                      "(flips one byte, then restores it) to check whether block 0 is changeable "
                      "(gen1a or gen2/CUID magic). A genuine card simply rejects the write.",
                      w_magic, NULL);
        break;
    case ID_HF_SETPW: {
        CloneJob *j = calloc(1, sizeof *j);
        if (!j) break;
        j->a = a;
        char t[64];
        get_wnd_text(a->setkey_entry, t, sizeof t);
        if (pmpro_parse_hex(t, j->key, 6) != 6) {
            free(j); toast(a, "Enter a 6-byte key (12 hex digits)"); break;
        }
        confirm_write(a, "Write this key to EVERY sector trailer? You will need it to read the card afterwards.",
                      w_setkey, j);
        break;
    }
    case ID_HF_REMOVEPW: {
        CloneJob *j = calloc(1, sizeof *j);
        if (!j) break;
        j->a = a;
        memset(j->key, 0xFF, 6);
        confirm_write(a, "Reset every sector key to the default FFFFFFFFFFFF?", w_setkey, j);
        break;
    }
    case ID_HF_SETUID: {
        UidJob *j = calloc(1, sizeof *j);
        if (!j) break;
        j->a = a;
        char ut[64], kt[64];
        get_wnd_text(a->uid_entry, ut, sizeof ut);
        if (pmpro_parse_hex(ut, j->uid, 4) != 4) {
            free(j); toast(a, "Enter a 4-byte UID in hex (e.g. DE AD BE EF)"); break;
        }
        get_wnd_text(a->key_entry, kt, sizeof kt);
        if (pmpro_parse_hex(kt, j->key, 6) != 6) memset(j->key, 0xFF, 6);
        confirm_write(a, "Overwrite block 0 UID on the magic card? (Only works on gen1a / gen2-CUID magic cards.)",
                      w_set_uid, j);
        break;
    }

    /* LF / HID */
    case ID_LF_READ:  start_op(a, w_read_lf, NULL); break;
    case ID_LF_COPY:  start_op(a, w_copy_lf, NULL); break;
    case ID_LF_ERASE: confirm_write(a, "Overwrite the LF card with a blank ID?", w_erase_lf, NULL); break;
    case ID_LF_WRITE: {
        char t[128];
        get_wnd_text(a->lf_entry, t, sizeof t);
        uint8_t fields[6];
        if (!pmpro_parse_em4100_input(t, fields)) {
            if (a->ctrl.lf_copy_have) { memcpy(fields, a->ctrl.lf_copy, 6); }
            else { toast(a, "Enter fob 'hi,lo', 'cust:card', 10-digit decimal, or 5/6-byte hex"); break; }
        }
        RawJob *j = calloc(1, sizeof *j);
        if (!j) break;
        j->a = a;
        j->payload[0] = 0x2D;
        memcpy(j->payload + 1, fields, 6);
        j->len = 7;
        confirm_write(a, "Write the 125 kHz LF card?", w_write_lf, j);
        break;
    }
    case ID_HID_READ: start_op(a, w_read_hid, NULL); break;
    case ID_HID_WRITE: {
        char t[128];
        get_wnd_text(a->hid_entry, t, sizeof t);
        HidJob *j = calloc(1, sizeof *j);
        if (!j) break;
        j->a = a;
        unsigned fc = 0, cn = 0;
        if (sscanf(t, "%u:%u", &fc, &cn) == 2 && fc <= 255 && cn <= 65535) {
            pmpro_encode_hid_wiegand26((uint8_t)fc, (uint16_t)cn, j->id);
        } else if (pmpro_parse_hex(t, j->id, 12) != 12) {
            free(j); toast(a, "Enter Wiegand-26 FC:CN (e.g. 123:45678) or 12-byte hex"); break;
        }
        confirm_write(a, "Write the HID prox card?", w_write_hid, j);
        break;
    }

    /* Crack */
    case ID_CRK_DICT:
    case ID_CRK_DARKSIDE:
    case ID_CRK_HARDNESTED:
    case ID_CRK_NESTED: {
        CrackJob *j = calloc(1, sizeof *j);
        if (!j) break;
        j->a = a;
        j->block = (uint8_t)get_spin_int(a->crack_block_ud, a->crack_block, 0, 255);
        j->type  = SendMessageA(a->crack_typeB, BM_GETCHECK, 0, 0) == BST_CHECKED ? 1 : 0;
        j->mode  = (id == ID_CRK_DICT) ? 0 : (id == ID_CRK_DARKSIDE) ? 1 :
                   (id == ID_CRK_HARDNESTED) ? 2 : 3;
        start_op(a, w_crack, j);
        break;
    }
    case ID_CRK_AUTOPWN:
        if (InterlockedCompareExchange(&a->busy, 0, 0)) { toast(a, "Busy…"); break; }
        if (file_dialog_save(a->hwnd,
                "Mifare Raw Dump (*.mfd)\0*.mfd\0All Files (*.*)\0*.*\0",
                "mfd", "card.mfd", "Save Autopwn Dump (.mfd)",
                a->mfd_path, sizeof a->mfd_path))
            start_op(a, w_autopwn, NULL);
        break;
    case ID_CRK_LOADKEYS: do_load_keys(a); break;
    case ID_CRK_KEYMAP:   open_keymap_window(a); break;
    case ID_CRK_SNIFF_START:
    case ID_CRK_SNIFF_SOLVE: {
        SniffJob *j = calloc(1, sizeof *j);
        if (!j) break;
        j->a = a;
        j->solve = (id == ID_CRK_SNIFF_SOLVE);
        char ut[64];
        get_wnd_text(a->sniff_uid_entry, ut, sizeof ut);
        if (pmpro_parse_hex(ut, j->uid, 4) != 4) {
            free(j); toast(a, "Enter a 4-byte target UID in hex (e.g. 73 9E 70 62)"); break;
        }
        start_op(a, w_sniff, j);
        break;
    }

    /* Dump */
    case ID_DMP_LOAD: {
        if (InterlockedCompareExchange(&a->busy, 0, 0)) { toast(a, "Busy…"); break; }
        char path[MAX_PATH], err[128];
        if (!file_dialog_open(a->hwnd,
                "Card Dumps (*.pmdump;*.mfd;*.bin;*.dump)\0*.pmdump;*.mfd;*.bin;*.dump\0All Files (*.*)\0*.*\0",
                "Load Card Dump", path, sizeof path))
            break;
        if (pmpro_dump_load(&a->ctrl.last, path, err, sizeof err)) {
            a->ctrl.have_last = true;
            editor_reload(a);
            post(a, K_DUMP, 1, "Loaded %s — %s / %s, UID %s, %d sector(s)%s%s",
                 path, a->ctrl.last.card_type, a->ctrl.last.frequency, a->ctrl.last.uid,
                 a->ctrl.last.n_blocks, a->ctrl.last.meta[0] ? " — " : "", a->ctrl.last.meta);
            toast(a, "Dump loaded into editor");
        } else {
            post(a, K_DUMP, 0, "Load failed: %s", err);
            toast(a, err);
        }
        break;
    }
    case ID_DMP_SAVE: {
        apply_editor(a);
        if (!a->ctrl.have_last) { toast(a, "Buffer empty — nothing to save"); break; }
        char path[MAX_PATH], err[128];
        if (!file_dialog_save(a->hwnd,
                "PM-Pro Dump (*.pmdump)\0*.pmdump\0Mifare Raw Dump (*.mfd)\0*.mfd\0All Files (*.*)\0*.*\0",
                "pmdump", "card.pmdump", "Save Card Dump", path, sizeof path))
            break;
        if (pmpro_dump_save_auto(&a->ctrl.last, path, err, sizeof err)) {
            post(a, K_DUMP, 1, "Saved -> %s", path);
            toast(a, "Dump saved");
        } else toast(a, err);
        break;
    }
    case ID_DMP_EXPORT: {
        apply_editor(a);
        if (!a->ctrl.have_last) { toast(a, "Buffer empty — nothing to export"); break; }
        char path[MAX_PATH], err[128];
        if (!file_dialog_save(a->hwnd,
                "Mifare Raw Dump (*.mfd)\0*.mfd\0All Files (*.*)\0*.*\0",
                "mfd", "card.mfd", "Export Raw .mfd", path, sizeof path))
            break;
        if (pmpro_dump_save_mfd(&a->ctrl.last, path, err, sizeof err)) {
            post(a, K_DUMP, 1, "Exported raw .mfd -> %s", path);
            toast(a, "Exported .mfd");
        } else toast(a, err);
        break;
    }
    case ID_DMP_IMPKEYS: do_load_keys(a); break;
    case ID_DMP_SAVEKEYS: {
        apply_editor(a);
        if (!a->ctrl.have_last) { toast(a, "Buffer empty — load a dump first"); break; }
        char path[MAX_PATH], err[128];
        if (!file_dialog_save(a->hwnd,
                "Key Dictionary (*.keys)\0*.keys\0All Files (*.*)\0*.*\0",
                "keys", "card.keys", "Export Trailer Keys (.keys)", path, sizeof path))
            break;
        int n = pmpro_dump_save_keys(&a->ctrl.last, path, err, sizeof err);
        if (n >= 0) {
            post(a, K_DUMP, 1, "Saved %d key(s) -> %s", n, path);
            toast(a, "Saved .keys file");
        } else toast(a, err);
        break;
    }
    case ID_DMP_KEYS2DICT: {
        apply_editor(a);
        if (!a->ctrl.have_last || a->ctrl.last.n_blocks == 0) {
            toast(a, "Buffer empty — load a dump first"); break;
        }
        static const uint8_t zero[6] = {0};
        int added = 0;
        for (int i = 0; i < a->ctrl.last.n_blocks; i++) {
            uint8_t d[256];
            int n = pmpro_parse_hex(a->ctrl.last.blocks[i], d, sizeof d);
            if (n < 16) continue;
            int tr = ((n / 16) - 1) * 16;
            if (memcmp(d + tr, zero, 6))      { furui_keys_add(d + tr); added++; }
            if (memcmp(d + tr + 10, zero, 6)) { furui_keys_add(d + tr + 10); added++; }
        }
        post(a, K_DUMP, 1, "Added %d key(s) from the buffer to the dictionary (%d total).",
             added, furui_keys_count());
        toast(a, "Added dump keys to dictionary");
        break;
    }
    case ID_DMP_APPLY: {
        int n = apply_editor(a);
        post(a, K_DUMP, n > 0, "Applied editor -> buffer (%d sector(s))", n);
        toast(a, n > 0 ? "Buffer updated from editor" : "Editor is empty");
        break;
    }
    case ID_DMP_RELOAD:
        if (!a->ctrl.have_last) { toast(a, "Buffer empty — read or load a card first"); break; }
        editor_reload(a);
        toast(a, "Editor reloaded from buffer");
        break;
    case ID_DMP_DIFF: {
        apply_editor(a);
        if (!a->ctrl.have_last) { toast(a, "Buffer empty — read or load a card first"); break; }
        char path[MAX_PATH], err[128];
        if (!file_dialog_open(a->hwnd,
                "Card Dumps (*.pmdump;*.mfd;*.bin;*.dump)\0*.pmdump;*.mfd;*.bin;*.dump\0All Files (*.*)\0*.*\0",
                "Select Dump B to Diff Against Buffer", path, sizeof path))
            break;
        pmpro_dump *other = calloc(1, sizeof *other);
        if (!other) break;
        if (pmpro_dump_load(other, path, err, sizeof err))
            open_diff_window(a, other, path);
        else
            toast(a, err);
        free(other);
        break;
    }

    /* Records (NDEF) */
    case ID_REC_TYPE:
        if (code == CBN_SELCHANGE)
            rec_switch_group(a, (int)SendMessageA(a->rec_type, CB_GETCURSEL, 0, 0));
        break;
    case ID_REC_ADD: {
        if (a->rec_msg.n >= NDEF_MAX_RECORDS) { toast(a, "Message is full"); break; }
        int before = a->rec_msg.n;
        if (rec_append_current(a) != 0 || a->rec_msg.n == before) {
            toast(a, "Fill in the record fields first"); break;
        }
        char d[NDEF_MAX_PAYLOAD + 128];
        ndef_record_describe(&a->rec_msg.rec[a->rec_msg.n - 1], d, sizeof d);
        post(a, K_RECORDS, 1, "Added record [%d]: %s", a->rec_msg.n - 1, d);
        toast(a, "Record added");
        break;
    }
    case ID_REC_REMOVE_LAST:
        if (ndef_msg_remove(&a->rec_msg, a->rec_msg.n - 1) == 0) {
            post(a, K_RECORDS, 1, "Removed last record (%d remaining).", a->rec_msg.n);
            toast(a, "Removed last record");
        } else {
            toast(a, "No records to remove");
        }
        break;
    case ID_REC_CLEAR:
        ndef_msg_init(&a->rec_msg);
        post(a, K_RECORDS, 1, "Cleared — message is now empty.");
        toast(a, "NDEF builder cleared");
        break;
    case ID_REC_PREVIEW: {
        if (a->rec_msg.n == 0) { toast(a, "Add a record first"); break; }
        uint8_t ndef[NDEF_MAX_MESSAGE];
        int nl = ndef_encode(&a->rec_msg, ndef, sizeof ndef);
        if (nl < 0) { toast(a, "Message too large"); break; }
        post(a, K_RECORDS, 1, "Preview: %d record(s), %d NDEF bytes", a->rec_msg.n, nl);
        for (int i = 0; i < a->rec_msg.n; i++) {
            char d[NDEF_MAX_PAYLOAD + 128];
            ndef_record_describe(&a->rec_msg.rec[i], d, sizeof d);
            post(a, K_RECORDS, 1, "  [%d] %s", i, d);
        }
        uint8_t image[16][64]; int used = 0;
        if (ndef_to_mifare(ndef, (size_t)nl, NULL, 16, image, &used) == 0)
            post(a, K_RECORDS, 1, "  -> Mifare 1K: MAD (sector 0) + data sectors 1..%d", used);
        else
            post(a, K_RECORDS, 0, "  -> too large for a 1K NDEF tag (~720 bytes max)");
        break;
    }
    case ID_REC_WRITE: {
        if (a->rec_msg.n == 0) { toast(a, "Add at least one record first"); break; }
        NdefJob *j = calloc(1, sizeof *j);
        if (!j) break;
        j->a = a;
        j->nl = ndef_encode(&a->rec_msg, j->ndef, sizeof j->ndef);
        if (j->nl < 0) { free(j); toast(a, "Message too large"); break; }
        confirm_write(a, "Write the NDEF message to the Mifare card? This rewrites sector 0 "
                         "(the MAD) and the NDEF data sectors with the standard NDEF keys.",
                      w_ndef_write, j);
        break;
    }
    case ID_REC_READ: start_op(a, w_ndef_read, NULL); break;

    /* Console */
    case ID_CON_SEND: {
        char t[256];
        get_wnd_text(a->hex_entry, t, sizeof t);
        RawJob *j = calloc(1, sizeof *j);
        if (!j) break;
        j->a = a;
        int n = pmpro_parse_hex(t, j->payload, sizeof j->payload);
        if (n <= 0) { free(j); toast(a, "Enter valid hex payload"); break; }
        j->len = n;
        start_op(a, w_raw, j);
        break;
    }
    }
}

/* ---- main window procedure --------------------------------------------- */

static LRESULT CALLBACK MainWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    App *a = (App *)GetWindowLongPtrA(hwnd, GWLP_USERDATA);
    switch (msg) {
    case WM_GETMINMAXINFO: {
        MINMAXINFO *mmi = (MINMAXINFO *)lp;
        mmi->ptMinTrackSize.x = 1020;
        mmi->ptMinTrackSize.y = 620;
        return 0;
    }
    case WM_SIZE:
        if (a) layout_main(a, LOWORD(lp), HIWORD(lp));
        return 0;

    case WM_NOTIFY:
        if (a && ((LPNMHDR)lp)->hwndFrom == a->tabs && ((LPNMHDR)lp)->code == TCN_SELCHANGE)
            show_tab(a, TabCtrl_GetCurSel(a->tabs));
        return 0;

    case WM_COMMAND:
        if (a) handle_command(a, LOWORD(wp), HIWORD(wp));
        return 0;

    case WM_TIMER:
        if (a && wp == TIMER_AUTOREAD && a->auto_read && a->ctrl.connected) {
            if (InterlockedCompareExchange(&a->busy, 1, 0) == 0) {
                HANDLE th = CreateThread(NULL, 0, w_autoread_thread, a, 0, NULL);
                if (th) CloseHandle(th);
                else    InterlockedExchange(&a->busy, 0);
            }
        }
        return 0;

    case WM_CTLCOLORSTATIC:
        if (a && (HWND)lp == a->status_lbl) {
            HDC hdc = (HDC)wp;
            SetBkMode(hdc, TRANSPARENT);
            if (a->status_mode == ST_OK) {
                SetTextColor(hdc, RGB(0x0F, 0x6B, 0x3E));
                return (LRESULT)a->br_ok;
            } else if (a->status_mode == ST_BUSY) {
                SetTextColor(hdc, RGB(0x12, 0x4E, 0x96));
                return (LRESULT)a->br_busy;
            } else {
                SetTextColor(hdc, RGB(0x9E, 0x1A, 0x1A));
                return (LRESULT)a->br_bad;
            }
        }
        break;

    case WM_APP_UIMSG:
        if (lp) ui_apply((UiMsg *)lp);
        return 0;

    case WM_APP_OPDONE:
        if (a) {
            if (a->cancel_btn) {
                ShowWindow(a->cancel_btn, SW_HIDE);
                EnableWindow(a->cancel_btn, TRUE);
            }
            if (a->status_mode == ST_BUSY) {
                char s[160];
                if (a->ctrl.connected) snprintf(s, sizeof s, "Connected — %s", pmpro_short_path(&a->ctrl.dev));
                else                   snprintf(s, sizeof s, "Not connected");
                set_status(a, a->ctrl.connected ? ST_OK : ST_BAD, s);
            }
        }
        return 0;

    case WM_APP_RECLOAD:
        if (lp) {
            RecLoad *rl = (RecLoad *)lp;
            rec_load_record(rl->a, &rl->rec);
            free(rl);
        }
        return 0;

    case WM_CLOSE:
        if (a) settings_save(a);
        DestroyWindow(hwnd);
        return 0;

    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

/* ---- entry point ------------------------------------------------------- */

int main(void)
{
    App a;
    memset(&a, 0, sizeof a);
    a.hinst = GetModuleHandleA(NULL);
    pmpro_ctrl_init(&a.ctrl);
    InitializeCriticalSection(&a.lock);

    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_WIN95_CLASSES | ICC_TAB_CLASSES | ICC_UPDOWN_CLASS };
    InitCommonControlsEx(&icc);

    if (LoadLibraryA("Msftedit.dll"))
        a.richedit_cls = "RichEdit50W";
    else {
        LoadLibraryA("Riched20.dll");
        a.richedit_cls = "RichEdit20A";
    }

    a.font_ui   = CreateFontA(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                              OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                              DEFAULT_PITCH | FF_SWISS, "Segoe UI");
    a.font_bold = CreateFontA(-14, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                              OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                              DEFAULT_PITCH | FF_SWISS, "Segoe UI");
    a.font_mono = CreateFontA(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                              OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                              FIXED_PITCH | FF_MODERN, "Consolas");

    a.br_ok    = CreateSolidBrush(RGB(0xDC, 0xF5, 0xE7));
    a.br_bad   = CreateSolidBrush(RGB(0xFA, 0xE1, 0xE1));
    a.br_busy  = CreateSolidBrush(RGB(0xDF, 0xEC, 0xFC));
    a.br_panel = GetSysColorBrush(COLOR_WINDOW);

    WNDCLASSEXA wc = {0};
    wc.cbSize        = sizeof wc;
    wc.lpfnWndProc   = MainWndProc;
    wc.hInstance     = a.hinst;
    wc.hCursor       = LoadCursorA(NULL, IDC_ARROW);
    wc.hIcon         = LoadIconA(a.hinst, MAKEINTRESOURCEA(101));
    wc.hIconSm       = (HICON)LoadImageA(a.hinst, MAKEINTRESOURCEA(101),
                                         IMAGE_ICON,
                                         GetSystemMetrics(SM_CXSMICON),
                                         GetSystemMetrics(SM_CYSMICON), 0);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = "PmProMainWnd";
    RegisterClassExA(&wc);

    WNDCLASSEXA pwc = wc;
    pwc.lpfnWndProc   = PanelWndProc;
    pwc.hbrBackground = GetSysColorBrush(COLOR_WINDOW);
    pwc.lpszClassName = "PmProPanel";
    RegisterClassExA(&pwc);

    WNDCLASSEXA dwc = wc;
    dwc.lpfnWndProc   = DiffWndProc;
    dwc.lpszClassName = "PmProDiffWnd";
    RegisterClassExA(&dwc);

    WNDCLASSEXA kwc = wc;
    kwc.lpfnWndProc   = KeyMapWndProc;
    kwc.lpszClassName = "PmProKeyMapWnd";
    RegisterClassExA(&kwc);

    a.hwnd = CreateWindowExA(0, "PmProMainWnd", "NFC PM-Pro",
                             WS_OVERLAPPEDWINDOW,
                             CW_USEDEFAULT, CW_USEDEFAULT, 1180, 740,
                             NULL, NULL, a.hinst, NULL);
    SetWindowLongPtrA(a.hwnd, GWLP_USERDATA, (LONG_PTR)&a);

    a.status_lbl = CreateWindowExA(WS_EX_STATICEDGE, "STATIC", "  Not connected  ",
                                   WS_CHILD | WS_VISIBLE | SS_CENTERIMAGE,
                                   12, 8, 250, 26, a.hwnd, NULL, a.hinst, NULL);
    SendMessageA(a.status_lbl, WM_SETFONT, (WPARAM)a.font_bold, TRUE);

    a.cancel_btn = CreateWindowExA(0, "BUTTON", "Cancel",
                                   WS_CHILD | BS_PUSHBUTTON | WS_TABSTOP,
                                   270, 7, 78, 28, a.hwnd, (HMENU)ID_CANCEL_OP, a.hinst, NULL);
    SendMessageA(a.cancel_btn, WM_SETFONT, (WPARAM)a.font_ui, TRUE);

    a.toast_lbl = CreateWindowExA(0, "STATIC", "Ready",
                                  WS_CHILD | WS_VISIBLE | SS_CENTERIMAGE,
                                  358, 11, 780, 22, a.hwnd, NULL, a.hinst, NULL);
    SendMessageA(a.toast_lbl, WM_SETFONT, (WPARAM)a.font_ui, TRUE);

    a.tabs = CreateWindowExA(0, WC_TABCONTROLA, "",
                             WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_TABSTOP,
                             8, 42, 1140, 650, a.hwnd, (HMENU)ID_TABS, a.hinst, NULL);
    SendMessageA(a.tabs, WM_SETFONT, (WPARAM)a.font_bold, TRUE);

    static const char *const tab_titles[NUM_PAGES] = {
        "Device", "HF · Mifare", "LF · HID", "Crack", "Dump", "Records", "Console"
    };
    for (int i = 0; i < NUM_PAGES; i++) {
        TCITEMA tie = {0};
        tie.mask = TCIF_TEXT;
        tie.pszText = (char *)tab_titles[i];
        TabCtrl_InsertItem(a.tabs, i, &tie);
        a.pages[i] = CreateWindowExA(0, "PmProPanel", "",
                                     WS_CHILD | WS_CLIPCHILDREN,
                                     12, 72, 1120, 600, a.hwnd, NULL, a.hinst, NULL);
    }

    build_page_device(&a,  a.pages[0]);
    build_page_hf(&a,      a.pages[1]);
    build_page_lfhid(&a,   a.pages[2]);
    build_page_crack(&a,   a.pages[3]);
    build_page_dump(&a,    a.pages[4]);
    build_page_records(&a, a.pages[5]);
    build_page_console(&a, a.pages[6]);

    show_tab(&a, 0);
    settings_load(&a);

    RECT rc;
    GetClientRect(a.hwnd, &rc);
    layout_main(&a, rc.right, rc.bottom);

    ShowWindow(a.hwnd, SW_SHOW);
    UpdateWindow(a.hwnd);

    MSG msg;
    while (GetMessageA(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }

    pmpro_ctrl_close(&a.ctrl);
    for (int i = 0; i < a.n_key_files; i++)
        free(a.key_files[i]);
    free(a.key_files);
    DeleteObject(a.font_ui);
    DeleteObject(a.font_bold);
    DeleteObject(a.font_mono);
    DeleteObject(a.br_ok);
    DeleteObject(a.br_bad);
    DeleteObject(a.br_busy);
    DeleteCriticalSection(&a.lock);
    return (int)msg.wParam;
}
