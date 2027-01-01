/*
 * controller.h — UI-agnostic device & card workflow controller.
 *
 * Holds the persistent device/session state (pmpro_ctrl) and implements every
 * hardware/card workflow used by the GUIs (GTK4 and Win32). UI frontends
 * supply a pmpro_ui_cb table to receive status/log lines, sector dumps, and
 * decoded NDEF records on whichever thread invokes the controller.
 *
 * Threading: callers are responsible for serializing access to pmpro_ctrl
 * (e.g. holding their own mutex/critical section around pmpro_ctrl_* calls).
 */
#ifndef PMPRO_CONTROLLER_H
#define PMPRO_CONTROLLER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dump.h"
#include "hidraw.h"
#include "ndef.h"

typedef enum {
    PMPRO_LOG_STATUS,
    PMPRO_LOG_TOAST,
    PMPRO_LOG_INFO,
    PMPRO_LOG_HF,
    PMPRO_LOG_LFHID,
    PMPRO_LOG_CRACK,
    PMPRO_LOG_DUMP,
    PMPRO_LOG_CONSOLE,
    PMPRO_LOG_RECORDS
} pmpro_log_kind;

typedef struct {
    void (*log)(void *ctx, pmpro_log_kind kind, int ok, const char *text);
    void (*sector)(void *ctx, pmpro_log_kind kind, int sector,
                   const uint8_t *data, size_t len);
    void (*rec_load)(void *ctx, const ndef_record *rec);
    void *ctx;
} pmpro_ui_cb;

typedef struct {
    pmpro_dev   dev;
    bool        opened;
    bool        connected;
    bool        mute;
    pmpro_dump  last;
    bool        have_last;
    uint8_t     cur_key[6];
    uint8_t     poll_uid[10];
    int         poll_uid_len;
    uint8_t     lf_copy[6];
    bool        lf_copy_have;
} pmpro_ctrl;

void pmpro_ctrl_init(pmpro_ctrl *c);
void pmpro_ctrl_close(pmpro_ctrl *c);
bool pmpro_ctrl_ensure_ready(pmpro_ctrl *c, const pmpro_ui_cb *cb);

void pmpro_ctrl_connect(pmpro_ctrl *c, const pmpro_ui_cb *cb);
void pmpro_ctrl_beep(pmpro_ctrl *c, const pmpro_ui_cb *cb);
void pmpro_ctrl_openfind(pmpro_ctrl *c, const pmpro_ui_cb *cb);
void pmpro_ctrl_identify(pmpro_ctrl *c, const pmpro_ui_cb *cb);
void pmpro_ctrl_magic(pmpro_ctrl *c, const pmpro_ui_cb *cb);

void pmpro_ctrl_read_hf(pmpro_ctrl *c, const pmpro_ui_cb *cb);
void pmpro_ctrl_autoread(pmpro_ctrl *c, const pmpro_ui_cb *cb);
void pmpro_ctrl_write_sector(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                             uint8_t sector, const uint8_t key[6],
                             const uint8_t *data, size_t datalen);
void pmpro_ctrl_format_sector(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                              uint8_t sector, const uint8_t key[6]);
void pmpro_ctrl_write_buffer(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                             const uint8_t key[6]);
void pmpro_ctrl_format_all(pmpro_ctrl *c, const pmpro_ui_cb *cb);
void pmpro_ctrl_erase_all(pmpro_ctrl *c, const pmpro_ui_cb *cb);
void pmpro_ctrl_set_key(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                        const uint8_t key[6]);
void pmpro_ctrl_set_uid(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                        const uint8_t uid[4], const uint8_t key[6]);

void pmpro_ctrl_read_lf(pmpro_ctrl *c, const pmpro_ui_cb *cb);
void pmpro_ctrl_copy_lf(pmpro_ctrl *c, const pmpro_ui_cb *cb);
void pmpro_ctrl_erase_lf(pmpro_ctrl *c, const pmpro_ui_cb *cb);
void pmpro_ctrl_write_lf(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                         const uint8_t *payload, size_t len);
void pmpro_ctrl_read_hid(pmpro_ctrl *c, const pmpro_ui_cb *cb);
void pmpro_ctrl_write_hid(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                          const uint8_t id[12]);

void pmpro_ctrl_ndef_write(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                           const uint8_t *ndef, size_t len);
void pmpro_ctrl_ndef_read(pmpro_ctrl *c, const pmpro_ui_cb *cb);

void pmpro_ctrl_crack(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                      uint8_t block, uint8_t type, int mode);
void pmpro_ctrl_autopwn(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                        const char *mfd_path);
void pmpro_ctrl_sniff(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                      const uint8_t uid[4], bool solve);
void pmpro_ctrl_raw(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                    const uint8_t *payload, size_t len);

#endif
