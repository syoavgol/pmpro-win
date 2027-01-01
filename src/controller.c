/*
 * controller.c — UI-agnostic device & card workflow controller.
 */
#include "controller.h"
#include "crack.h"
#include "hardnested_glue.h"
#include "nested.h"
#include "protocol.h"
#include "session.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static void emit_log(const pmpro_ui_cb *cb, pmpro_log_kind kind, int ok,
                     const char *fmt, ...)
{
    if (!cb || !cb->log) return;
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    cb->log(cb->ctx, kind, ok, buf);
}

static void emit_sector(const pmpro_ui_cb *cb, pmpro_log_kind kind,
                        int sector, const uint8_t *data, size_t len)
{
    if (!cb || !cb->sector) return;
    cb->sector(cb->ctx, kind, sector, data, len);
}

static void emit_rec_load(const pmpro_ui_cb *cb, const ndef_record *rec)
{
    if (!cb || !cb->rec_load) return;
    cb->rec_load(cb->ctx, rec);
}

static void ctrl_beep(pmpro_ctrl *c)
{
    if (!c->mute)
        furui_beep(&c->dev, 0x01, 0x02);
}

void pmpro_ctrl_init(pmpro_ctrl *c)
{
    memset(c, 0, sizeof *c);
    memset(c->cur_key, 0xFF, 6);
    pmpro_dump_init(&c->last);
}

void pmpro_ctrl_close(pmpro_ctrl *c)
{
    if (c->opened) {
        pmpro_close(&c->dev);
        c->opened = false;
    }
    c->connected = false;
}

bool pmpro_ctrl_ensure_ready(pmpro_ctrl *c, const pmpro_ui_cb *cb)
{
    if (c->opened && c->dev.io_err) {
        pmpro_close(&c->dev);
        c->opened = false;
        c->connected = false;
    }
    if (!c->opened) {
        if (!pmpro_open(&c->dev, NULL)) {
            emit_log(cb, PMPRO_LOG_STATUS, 0, "No device");
            emit_log(cb, PMPRO_LOG_TOAST, 0, "%s", c->dev.err);
            return false;
        }
        c->opened = true;
    }
    if (!c->connected) {
        c->connected = furui_connect(&c->dev) != 0;
        if (c->connected) {
            emit_log(cb, PMPRO_LOG_STATUS, 1, "Connected — %s",
                     pmpro_short_path(&c->dev));
        } else {
            if (c->dev.io_err) {
                pmpro_close(&c->dev);
                c->opened = false;
            }
            emit_log(cb, PMPRO_LOG_STATUS, 0, "Handshake failed");
            emit_log(cb, PMPRO_LOG_TOAST, 0, "Connect failed");
            return false;
        }
    }
    return true;
}

void pmpro_ctrl_connect(pmpro_ctrl *c, const pmpro_ui_cb *cb)
{
    if (!pmpro_ctrl_ensure_ready(c, cb)) return;
    if (c->connected) {
        emit_log(cb, PMPRO_LOG_INFO, 1,
                 "FR-RATEL connected on %s. Handshake OK (RC4/CRC16).",
                 pmpro_short_path(&c->dev));
        emit_log(cb, PMPRO_LOG_TOAST, 1, "Connected");
        ctrl_beep(c);
    } else {
        emit_log(cb, PMPRO_LOG_STATUS, 0, "Handshake failed");
        emit_log(cb, PMPRO_LOG_TOAST, 0, "Connect failed");
    }
}

void pmpro_ctrl_beep(pmpro_ctrl *c, const pmpro_ui_cb *cb)
{
    if (!pmpro_ctrl_ensure_ready(c, cb)) return;
    int ok = furui_beep(&c->dev, 0x01, 0x02);
    emit_log(cb, PMPRO_LOG_TOAST, ok, ok ? "Beep" : "Beep failed");
}

void pmpro_ctrl_openfind(pmpro_ctrl *c, const pmpro_ui_cb *cb)
{
    if (!pmpro_ctrl_ensure_ready(c, cb)) return;
    int ok = furui_openfind(&c->dev);
    emit_log(cb, PMPRO_LOG_TOAST, ok, ok ? "Scan indicator on" : "Find failed");
}

/* ---- HF read & display ------------------------------------------------- */

static void read_hf_show(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                         const furui_hf_card *card)
{
    uid_info ui;
    pmpro_decode_uid(card->uid, (size_t)card->uid_len, &ui);
    char tail[32];
    pmpro_hex(card->tail, (size_t)card->tail_len, tail, sizeof tail);
    emit_log(cb, PMPRO_LOG_HF, 1,
             "HF (13.56 MHz)  UID: %s (%d-byte)   [ATQA/SAK: %s]",
             ui.uid, ui.uid_len, tail);

    pmpro_dump_init(&c->last);
    snprintf(c->last.card_type, sizeof c->last.card_type, "ISO14443A");
    snprintf(c->last.frequency, sizeof c->last.frequency, "13.56MHz");
    snprintf(c->last.uid, sizeof c->last.uid, "%s", ui.uid);
    c->have_last = true;

    char kh[20];
    pmpro_hex(c->cur_key, 6, kh, sizeof kh);
    uint16_t atqa = card->tail_len >= 2
        ? (uint16_t)(card->tail[0] | ((uint16_t)card->tail[1] << 8)) : 0;
    int sak0 = -1, nsec = 16, open_sectors = 0, active = 0;

    for (int s = 0; s < nsec; s++) {
        uint8_t blk[256], usekey[6];
        size_t want = furui_sector_bytes(s);
        uint8_t fb = (uint8_t)furui_sector_first_block(s);
        int usetype = -1;
        if (!active) furui_activate(&c->dev);
        size_t bl = furui_read_sector(&c->dev, (uint8_t)s, 1, c->cur_key,
                                      NULL, blk, sizeof blk);
        if (bl >= want) { memcpy(usekey, c->cur_key, 6); usetype = 0; }
        if (usetype < 0) {
            uint8_t fk[6];
            if (furui_dict_attack(&c->dev, fb, 0, fk)) {
                furui_activate(&c->dev);
                bl = furui_read_sector(&c->dev, (uint8_t)s, 1, fk, NULL,
                                       blk, sizeof blk);
                if (bl >= want) { memcpy(usekey, fk, 6); usetype = 0; }
            }
            if (usetype < 0 && furui_dict_attack(&c->dev, fb, 1, fk)) {
                furui_activate(&c->dev);
                bl = furui_read_sector(&c->dev, (uint8_t)s, 2, NULL, fk,
                                       blk, sizeof blk);
                if (bl >= want) { memcpy(usekey, fk, 6); usetype = 1; }
            }
        }
        active = (usetype >= 0);
        if (usetype >= 0) {
            open_sectors++;
            if (s == 0) {
                sak0 = blk[5];
                int det = 0;
                pmpro_card_type((uint8_t)sak0, atqa, card->uid_len, &det);
                if (det > 0) nsec = det;
            }
            if (usetype == 0) memcpy(blk + want - 16, usekey, 6);
            else              memcpy(blk + want - 6, usekey, 6);
            char h[PMPRO_LINE];
            pmpro_hex(blk, want, h, sizeof h);
            pmpro_dump_add_block(&c->last, h);
            emit_sector(cb, PMPRO_LOG_HF, s, blk, want);
        }
    }
    const char *ct = pmpro_card_type(sak0 >= 0 ? (uint8_t)sak0 : 0xFF,
                                     atqa, card->uid_len, NULL);
    emit_log(cb, PMPRO_LOG_HF, 1, "Type: %s", ct);
    snprintf(c->last.card_type, sizeof c->last.card_type, "%s", ct);
    if (!open_sectors)
        emit_log(cb, PMPRO_LOG_HF, 0,
                 "no sectors readable (tried key %s + dictionary). "
                 "Recover keys on the Crack tab, load a .keys file, or import a dump's keys.",
                 kh);
    else
        emit_log(cb, PMPRO_LOG_HF, 1,
                 "%d/%d sectors -> buffer (Clone, or the Dump tab)",
                 open_sectors, nsec);
    emit_log(cb, PMPRO_LOG_TOAST, 1, "HF card read");
    ctrl_beep(c);
}

void pmpro_ctrl_read_hf(pmpro_ctrl *c, const pmpro_ui_cb *cb)
{
    if (!pmpro_ctrl_ensure_ready(c, cb)) return;
    furui_hf_card card;
    if (furui_read_hf(&c->dev, &card)) {
        memcpy(c->poll_uid, card.uid, (size_t)card.uid_len);
        c->poll_uid_len = card.uid_len;
        read_hf_show(c, cb, &card);
    } else {
        emit_log(cb, PMPRO_LOG_HF, 0, "HF: no card on reader");
        emit_log(cb, PMPRO_LOG_TOAST, 0, "No HF card");
    }
}

void pmpro_ctrl_autoread(pmpro_ctrl *c, const pmpro_ui_cb *cb)
{
    if (!c->connected) return;
    furui_hf_card card;
    if (furui_read_hf(&c->dev, &card)) {
        if (card.uid_len != c->poll_uid_len ||
            memcmp(card.uid, c->poll_uid, (size_t)card.uid_len) != 0) {
            memcpy(c->poll_uid, card.uid, (size_t)card.uid_len);
            c->poll_uid_len = card.uid_len;
            read_hf_show(c, cb, &card);
        }
    } else if (c->dev.io_err) {
        pmpro_close(&c->dev);
        c->opened = false;
        c->connected = false;
        emit_log(cb, PMPRO_LOG_STATUS, 0, "Disconnected");
    } else {
        c->poll_uid_len = 0;
    }
}

void pmpro_ctrl_identify(pmpro_ctrl *c, const pmpro_ui_cb *cb)
{
    if (!pmpro_ctrl_ensure_ready(c, cb)) return;
    furui_tag_id t;
    char hbuf[256];
    switch (furui_identify(&c->dev, &t)) {
    case FURUI_TAG_HF: {
        uid_info ui;
        pmpro_decode_uid(t.hf.uid, (size_t)t.hf.uid_len, &ui);
        char tail[32];
        pmpro_hex(t.hf.tail, (size_t)t.hf.tail_len, tail, sizeof tail);
        const char *magic = t.magic_gen1a ? "  |  gen1a magic (UID-changeable)" : "";
        emit_log(cb, PMPRO_LOG_INFO, 1,
                 "Identified: %s  |  UID %s (%d-byte)  |  13.56 MHz%s",
                 t.type, ui.uid, ui.uid_len, magic);
        emit_log(cb, PMPRO_LOG_HF, 1, "Identify -> %s", t.type);
        emit_log(cb, PMPRO_LOG_HF, 1,
                 "  UID %s (%d-byte)   ATQA %04X  SAK %02X   [tail %s]%s",
                 ui.uid, ui.uid_len, t.atqa, t.sak, tail, magic);
        memcpy(c->poll_uid, t.hf.uid, (size_t)t.hf.uid_len);
        c->poll_uid_len = t.hf.uid_len;
        emit_log(cb, PMPRO_LOG_TOAST, 1, "Identified: %s", t.type);
        ctrl_beep(c);
        break;
    }
    case FURUI_TAG_LF: {
        pmpro_hex(t.data, t.data_len, hbuf, sizeof hbuf);
        emit_log(cb, PMPRO_LOG_INFO, 1,
                 "Identified: %s (125 kHz LF)  |  %s", t.type, hbuf);
        emit_log(cb, PMPRO_LOG_LFHID, 1,
                 "Identify -> LF (125 kHz)  data: %s", hbuf);
        em4100_info em;
        if (pmpro_decode_em4100(t.data, t.data_len, &em))
            emit_log(cb, PMPRO_LOG_LFHID, 1,
                     "  EM4100: id %s  customer %u  card %u  (fob %s)",
                     em.hex, em.customer, em.card_number, em.fob_text);
        emit_log(cb, PMPRO_LOG_TOAST, 1, "Identified: 125 kHz LF tag");
        ctrl_beep(c);
        break;
    }
    case FURUI_TAG_HID: {
        pmpro_hex(t.data, t.data_len, hbuf, sizeof hbuf);
        uint8_t fc; uint16_t cn;
        if (pmpro_decode_hid_wiegand26(t.data, t.data_len, &fc, &cn)) {
            emit_log(cb, PMPRO_LOG_INFO, 1,
                     "Identified: HID Prox  |  FC %u Card %u  |  %s",
                     fc, cn, hbuf);
            emit_log(cb, PMPRO_LOG_LFHID, 1,
                     "Identify -> HID prox (%zu bytes): %s  [Wiegand-26 FC %u, Card %u]",
                     t.data_len, hbuf, fc, cn);
        } else {
            emit_log(cb, PMPRO_LOG_INFO, 1, "Identified: HID Prox  |  %s", hbuf);
            emit_log(cb, PMPRO_LOG_LFHID, 1,
                     "Identify -> HID prox (%zu bytes): %s", t.data_len, hbuf);
        }
        emit_log(cb, PMPRO_LOG_TOAST, 1, "Identified: HID prox");
        ctrl_beep(c);
        break;
    }
    default:
        emit_log(cb, PMPRO_LOG_INFO, 0,
                 "No tag detected on the reader "
                 "(tried HF 13.56 MHz, LF 125 kHz, and HID prox).");
        emit_log(cb, PMPRO_LOG_TOAST, 0, "No tag found");
    }
}

void pmpro_ctrl_magic(pmpro_ctrl *c, const pmpro_ui_cb *cb)
{
    if (!pmpro_ctrl_ensure_ready(c, cb)) return;
    char d[160];
    furui_magic_kind k = furui_magic_test(&c->dev, d, sizeof d);
    const char *label =
        k == FURUI_MAGIC_GEN1A  ? "gen1a magic (UID-changeable)" :
        k == FURUI_MAGIC_GEN2   ? "gen2/CUID magic (UID-changeable)" :
        k == FURUI_MAGIC_NONE   ? "genuine card (not magic)" :
        k == FURUI_MAGIC_NOCARD ? "no HF card" : "couldn't probe";
    int magic = (k == FURUI_MAGIC_GEN1A || k == FURUI_MAGIC_GEN2);
    emit_log(cb, PMPRO_LOG_HF, magic, "Magic test: %s — %s", label, d);
    emit_log(cb, PMPRO_LOG_TOAST, magic, "Magic test: %s", label);
    if (magic) ctrl_beep(c);
}

/* ---- LF & HID ---------------------------------------------------------- */

void pmpro_ctrl_read_lf(pmpro_ctrl *c, const pmpro_ui_cb *cb)
{
    if (!pmpro_ctrl_ensure_ready(c, cb)) return;
    uint8_t cmd[3] = {0x28, 0x01, 0x00}, resp[FURUI_MAXMSG];
    size_t r = furui_exec(&c->dev, cmd, 3, resp, sizeof resp, 5000);
    if (r >= 3 && resp[2] == 1) {
        size_t dlen = (r > 5) ? r - 5 : 0;
        char hbuf[256];
        pmpro_hex(resp + 3, dlen, hbuf, sizeof hbuf);
        emit_log(cb, PMPRO_LOG_LFHID, 1, "LF (125 kHz)  data: %s", hbuf);
        pmpro_dump_init(&c->last);
        snprintf(c->last.card_type, sizeof c->last.card_type, "EM4100/ID");
        snprintf(c->last.frequency, sizeof c->last.frequency, "125kHz");
        snprintf(c->last.uid, sizeof c->last.uid, "%.120s", hbuf);
        c->have_last = true;
        em4100_info em;
        if (pmpro_decode_em4100(resp + 3, dlen, &em)) {
            emit_log(cb, PMPRO_LOG_LFHID, 1,
                     "  EM4100: id %s  customer %u  card %u  (fob %s)",
                     em.hex, em.customer, em.card_number, em.fob_text);
            snprintf(c->last.meta, sizeof c->last.meta,
                     "EM4100 id %s customer %u card %u fob %s",
                     em.hex, em.customer, em.card_number, em.fob_text);
        }
        emit_log(cb, PMPRO_LOG_TOAST, 1, "LF card read");
        ctrl_beep(c);
    } else {
        emit_log(cb, PMPRO_LOG_LFHID, 0, "LF: no 125 kHz card on reader");
        emit_log(cb, PMPRO_LOG_TOAST, 0, "No LF card");
    }
}

void pmpro_ctrl_copy_lf(pmpro_ctrl *c, const pmpro_ui_cb *cb)
{
    if (!pmpro_ctrl_ensure_ready(c, cb)) return;
    uint8_t cmd[3] = {0x28, 0x01, 0x00}, resp[FURUI_MAXMSG];
    size_t r = furui_exec(&c->dev, cmd, 3, resp, sizeof resp, 5000);
    if (r >= 3 && resp[2] == 1) {
        size_t dlen = r > 5 ? r - 5 : 0;
        int nb = dlen < 6 ? (int)dlen : 6;
        memset(c->lf_copy, 0, 6);
        memcpy(c->lf_copy, resp + 3, (size_t)nb);
        c->lf_copy_have = true;
        char hbuf[32];
        pmpro_hex(c->lf_copy, 6, hbuf, sizeof hbuf);
        emit_log(cb, PMPRO_LOG_LFHID, 1,
                 "LF copied: %s — swap to a blank T5577/EM4305 and "
                 "click \"Write LF card\" (best-effort; verify the result).",
                 hbuf);
        emit_log(cb, PMPRO_LOG_TOAST, 1, "LF copied to buffer");
        ctrl_beep(c);
    } else {
        emit_log(cb, PMPRO_LOG_LFHID, 0, "LF: no card to copy");
        emit_log(cb, PMPRO_LOG_TOAST, 0, "No LF card");
    }
}

void pmpro_ctrl_erase_lf(pmpro_ctrl *c, const pmpro_ui_cb *cb)
{
    if (!pmpro_ctrl_ensure_ready(c, cb)) return;
    char detail[256];
    int ok = furui_erase_lf(&c->dev, detail, sizeof detail);
    emit_log(cb, PMPRO_LOG_LFHID, ok, "%s", detail);
    emit_log(cb, PMPRO_LOG_TOAST, ok, ok ? "LF erased" : "LF erase failed");
    if (ok) ctrl_beep(c);
}

void pmpro_ctrl_write_lf(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                         const uint8_t *payload, size_t len)
{
    if (!pmpro_ctrl_ensure_ready(c, cb)) return;
    char hbuf[256];
    pmpro_hex(payload, len, hbuf, sizeof hbuf);
    int ok = furui_write_lf(&c->dev, payload + 1);
    emit_log(cb, PMPRO_LOG_LFHID, ok,
             ok ? "LF write OK (%s)" : "LF write FAILED (%s)", hbuf);
    emit_log(cb, PMPRO_LOG_TOAST, ok, ok ? "Wrote LF card" : "LF write failed");
    if (ok) ctrl_beep(c);
}

void pmpro_ctrl_read_hid(pmpro_ctrl *c, const pmpro_ui_cb *cb)
{
    if (!pmpro_ctrl_ensure_ready(c, cb)) return;
    uint8_t buf[64];
    size_t n = furui_read_hid(&c->dev, buf, sizeof buf);
    if (n) {
        char hbuf[256];
        pmpro_hex(buf, n, hbuf, sizeof hbuf);
        uint8_t fc; uint16_t cn;
        if (pmpro_decode_hid_wiegand26(buf, n, &fc, &cn))
            emit_log(cb, PMPRO_LOG_LFHID, 1,
                     "HID prox (%zu bytes): %s  [Wiegand-26 FC %u, Card %u]",
                     n, hbuf, fc, cn);
        else
            emit_log(cb, PMPRO_LOG_LFHID, 1,
                     "HID prox (%zu bytes): %s", n, hbuf);
        emit_log(cb, PMPRO_LOG_TOAST, 1, "HID card read");
        ctrl_beep(c);
    } else {
        emit_log(cb, PMPRO_LOG_LFHID, 0, "HID: no prox card on reader");
        emit_log(cb, PMPRO_LOG_TOAST, 0, "No HID card");
    }
}

void pmpro_ctrl_write_hid(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                          const uint8_t id[12])
{
    if (!pmpro_ctrl_ensure_ready(c, cb)) return;
    char hbuf[64];
    pmpro_hex(id, 12, hbuf, sizeof hbuf);
    int ok = furui_write_hid(&c->dev, id);
    emit_log(cb, PMPRO_LOG_LFHID, ok,
             ok ? "HID write OK (%s)" : "HID write FAILED (%s)", hbuf);
    emit_log(cb, PMPRO_LOG_TOAST, ok, ok ? "Wrote HID card" : "HID write failed");
    if (ok) ctrl_beep(c);
}

/* ---- HF sector & whole-card helpers ------------------------------------ */

static const uint8_t ACC_DEFAULT[4] = {0xFF, 0x07, 0x80, 0x69};
static const uint8_t KEY_FF6[6]     = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

static int hf_find_key(pmpro_ctrl *c, int s, uint8_t key[6], int *type)
{
    uint8_t blk[256];
    size_t want = furui_sector_bytes(s);
    uint8_t fb = (uint8_t)furui_sector_first_block(s);
    furui_activate(&c->dev);
    if (furui_read_sector(&c->dev, (uint8_t)s, 1, c->cur_key, NULL, blk,
                          sizeof blk) >= want) {
        memcpy(key, c->cur_key, 6);
        *type = 0;
        return 1;
    }
    uint8_t fk[6];
    if (furui_dict_attack(&c->dev, fb, 0, fk)) {
        memcpy(key, fk, 6); *type = 0; return 1;
    }
    if (furui_dict_attack(&c->dev, fb, 1, fk)) {
        memcpy(key, fk, 6); *type = 1; return 1;
    }
    return 0;
}

static int hf_read(pmpro_ctrl *c, int s, uint8_t cur[256], uint8_t key[6],
                   int *type)
{
    if (!hf_find_key(c, s, key, type)) return 0;
    size_t want = furui_sector_bytes(s);
    furui_activate(&c->dev);
    return furui_read_sector(&c->dev, (uint8_t)s, *type ? 2 : 1,
                             *type ? NULL : key, *type ? key : NULL,
                             cur, want) >= want;
}

static int hf_verify(pmpro_ctrl *c, int s, const uint8_t out[256])
{
    uint8_t cur[256], key[6]; int type;
    if (!hf_read(c, s, cur, key, &type)) return 0;
    size_t want = furui_sector_bytes(s);
    size_t start = (s == 0) ? 16 : 0;
    if (memcmp(cur + start, out + start, (want - 16) - start) != 0) return 0;
    if (memcmp(cur + want - 10, out + want - 10, 4) != 0) return 0;
    return 1;
}

static int hf_try_keyb(pmpro_ctrl *c, int s, const uint8_t out[256],
                       const uint8_t kb[6])
{
    size_t want = furui_sector_bytes(s);
    furui_activate(&c->dev);
    furui_write_sector(&c->dev, (uint8_t)s, 2, NULL, kb, out, want);
    return hf_verify(c, s, out);
}

enum { TW_OK, TW_DENIED, TW_NOKEY };

static int hf_write(pmpro_ctrl *c, const pmpro_ui_cb *cb, int s,
                    const uint8_t out[256])
{
    uint8_t key[6]; int type;
    if (!hf_find_key(c, s, key, &type)) return TW_NOKEY;
    size_t want = furui_sector_bytes(s);
    uint8_t fb = (uint8_t)furui_sector_first_block(s);
    furui_activate(&c->dev);
    furui_write_sector(&c->dev, (uint8_t)s, type ? 2 : 1,
                       type ? NULL : key, type ? key : NULL, out, want);
    if (hf_verify(c, s, out)) return TW_OK;

    uint8_t kb[6];
    if (furui_dict_attack(&c->dev, fb, 1, kb) && hf_try_keyb(c, s, out, kb))
        return TW_OK;

    char log[256];
    emit_log(cb, PMPRO_LOG_HF, 1,
             "  sector %d: recovering Key B via nested (slow)…", s);
    if (furui_nested_auto(&c->dev, fb, 1, kb, log, sizeof log)) {
        furui_keys_add(kb);
        if (hf_try_keyb(c, s, out, kb)) return TW_OK;
    }
    return TW_DENIED;
}

static int format_ok(pmpro_ctrl *c, int s)
{
    uint8_t cur[256];
    size_t want = furui_sector_bytes(s);
    furui_activate(&c->dev);
    if (furui_read_sector(&c->dev, (uint8_t)s, 1, KEY_FF6, NULL,
                          cur, want) < want)
        return 0;
    size_t start = (s == 0) ? 16 : 0;
    for (size_t i = start; i < want - 16; i++) if (cur[i]) return 0;
    return memcmp(cur + want - 10, ACC_DEFAULT, 4) == 0;
}

static int hf_format_sector(pmpro_ctrl *c, const pmpro_ui_cb *cb, int s,
                            const uint8_t out[256])
{
    uint8_t key[6]; int type;
    if (!hf_find_key(c, s, key, &type)) return TW_NOKEY;
    size_t want = furui_sector_bytes(s);
    uint8_t fb = (uint8_t)furui_sector_first_block(s);

    furui_activate(&c->dev);
    furui_write_sector(&c->dev, (uint8_t)s, type ? 2 : 1,
                       type ? NULL : key, type ? key : NULL, out, want);
    if (hf_verify(c, s, out)) return TW_OK;
    furui_activate(&c->dev);
    furui_format_sector(&c->dev, (uint8_t)s, type ? 2 : 1,
                        type ? NULL : key, type ? key : NULL);
    if (format_ok(c, s)) return TW_OK;

    uint8_t kb[6];
    for (int pass = 0; pass < 2; pass++) {
        int have;
        if (pass == 0) {
            have = furui_dict_attack(&c->dev, fb, 1, kb);
        } else {
            char log[256];
            emit_log(cb, PMPRO_LOG_HF, 1,
                     "  sector %d: recovering Key B via nested (slow)…", s);
            have = furui_nested_auto(&c->dev, fb, 1, kb, log, sizeof log);
            if (have) furui_keys_add(kb);
        }
        if (!have) continue;
        if (hf_try_keyb(c, s, out, kb)) return TW_OK;
        furui_activate(&c->dev);
        furui_format_sector(&c->dev, (uint8_t)s, 2, NULL, kb);
        if (format_ok(c, s)) return TW_OK;
    }
    return TW_DENIED;
}

static int hf_detect_sectors(pmpro_ctrl *c)
{
    uint8_t cur[256], key[6]; int type;
    int nsec = 16;
    if (hf_read(c, 0, cur, key, &type)) {
        int det = 0;
        pmpro_card_type(cur[5], 0, 0, &det);
        if (det > 0) nsec = det;
    }
    return nsec;
}

static void tw_report(const pmpro_ui_cb *cb, int s, int r, const char *okmsg)
{
    if (r == TW_OK)
        emit_log(cb, PMPRO_LOG_HF, 1, "  sector %d %s", s, okmsg);
    else if (r == TW_DENIED)
        emit_log(cb, PMPRO_LOG_HF, 0,
                 "  sector %d: write rejected — Key B not usable%s", s,
                 s == 0 ? " (sector 0 block 0 is read-only on a normal card — needs a magic card)" : "");
    else
        emit_log(cb, PMPRO_LOG_HF, 0, "  sector %d: no key found", s);
}

void pmpro_ctrl_write_sector(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                             uint8_t sector, const uint8_t key[6],
                             const uint8_t *data, size_t datalen)
{
    if (!pmpro_ctrl_ensure_ready(c, cb)) return;
    furui_activate(&c->dev);
    int ok = furui_write_sector(&c->dev, sector, 1, key, NULL, data, datalen);
    emit_log(cb, PMPRO_LOG_HF, ok,
             ok ? "Wrote sector %d (%zu bytes)" : "Write sector %d FAILED",
             sector, datalen);
    emit_log(cb, PMPRO_LOG_TOAST, ok, ok ? "Sector written" : "Write failed");
    if (ok) ctrl_beep(c);
}

void pmpro_ctrl_format_sector(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                              uint8_t sector, const uint8_t key[6])
{
    if (!pmpro_ctrl_ensure_ready(c, cb)) return;
    int ok = furui_format_sector(&c->dev, sector, 1, key, NULL);
    emit_log(cb, PMPRO_LOG_HF, ok,
             ok ? "Formatted sector %d (data zeroed, default trailer)"
                : "Format sector %d FAILED", sector);
    emit_log(cb, PMPRO_LOG_TOAST, ok, ok ? "Sector formatted" : "Format failed");
    if (ok) ctrl_beep(c);
}

void pmpro_ctrl_write_buffer(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                             const uint8_t key[6])
{
    if (!pmpro_ctrl_ensure_ready(c, cb)) return;
    if (!c->have_last || c->last.n_blocks == 0) {
        emit_log(cb, PMPRO_LOG_TOAST, 0,
                 "Buffer empty — read an HF card or load a dump first");
        return;
    }
    int wrote = 0;
    for (int s = 0; s < c->last.n_blocks; s++) {
        uint8_t data[256];
        int dl = pmpro_parse_hex(c->last.blocks[s], data, sizeof data);
        if (dl <= 0) continue;
        if (dl >= 16) memcpy(data + dl - 16, key, 6);
        if ((size_t)dl == furui_sector_bytes(s)) {
            char why[256];
            if (!pmpro_valid_access_bits(data + dl - 16, why, sizeof why)) {
                emit_log(cb, PMPRO_LOG_HF, 0, "  sector %d SKIPPED: %s", s, why);
                continue;
            }
        }
        furui_activate(&c->dev);
        if (furui_write_sector(&c->dev, (uint8_t)s, 1, key, NULL,
                               data, (size_t)dl)) {
            wrote++;
            emit_log(cb, PMPRO_LOG_HF, 1, "  wrote sector %d (%d bytes)", s, dl);
        } else {
            emit_log(cb, PMPRO_LOG_HF, 0, "  sector %d write FAILED", s);
        }
    }
    emit_log(cb, PMPRO_LOG_TOAST, wrote > 0,
             "Wrote %d/%d buffered sectors", wrote, c->last.n_blocks);
    if (wrote) ctrl_beep(c);
}

void pmpro_ctrl_format_all(pmpro_ctrl *c, const pmpro_ui_cb *cb)
{
    if (!pmpro_ctrl_ensure_ready(c, cb)) return;
    int nsec = hf_detect_sectors(c);
    emit_log(cb, PMPRO_LOG_HF, 1,
             "Format memory: resetting %d sectors to defaults…", nsec);
    int done = 0, needB = 0;
    for (int s = 0; s < nsec; s++) {
        uint8_t out[256];
        size_t want = furui_sector_bytes(s);
        memset(out, 0, want - 16);
        if (s == 0) {
            uint8_t cur[256], key[6]; int type;
            if (hf_read(c, 0, cur, key, &type)) memcpy(out, cur, 16);
        }
        memset(out + want - 16, 0xFF, 6);
        memcpy(out + want - 10, ACC_DEFAULT, 4);
        memset(out + want - 6,  0xFF, 6);
        int r = hf_format_sector(c, cb, s, out);
        tw_report(cb, s, r, "formatted (keys -> FF)");
        if (r == TW_OK) done++; else if (r == TW_DENIED) needB++;
    }
    emit_log(cb, PMPRO_LOG_TOAST, done > 0,
             "Formatted %d/%d sectors%s", done, nsec,
             needB ? " - some need Key B" : "");
    if (done) { furui_keys_add(KEY_FF6); ctrl_beep(c); }
}

void pmpro_ctrl_erase_all(pmpro_ctrl *c, const pmpro_ui_cb *cb)
{
    if (!pmpro_ctrl_ensure_ready(c, cb)) return;
    int nsec = hf_detect_sectors(c);
    emit_log(cb, PMPRO_LOG_HF, 1,
             "Erase: zeroing data blocks across %d sectors (keeping the card usable)…",
             nsec);
    int done = 0, needB = 0;
    for (int s = 0; s < nsec; s++) {
        uint8_t cur[256], key[6]; int type;
        if (!hf_read(c, s, cur, key, &type)) {
            emit_log(cb, PMPRO_LOG_HF, 0, "  sector %d: no key found", s);
            continue;
        }
        uint8_t out[256];
        size_t want = furui_sector_bytes(s);
        memset(out, 0, want - 16);
        if (s == 0) memcpy(out, cur, 16);
        memcpy(out + want - 16, key, 6);
        memcpy(out + want - 10, ACC_DEFAULT, 4);
        memcpy(out + want - 6,  key, 6);
        int r = hf_write(c, cb, s, out);
        tw_report(cb, s, r, "erased");
        if (r == TW_OK) done++; else if (r == TW_DENIED) needB++;
    }
    emit_log(cb, PMPRO_LOG_TOAST, done > 0,
             "Erased %d/%d sectors%s", done, nsec,
             needB ? " - some need Key B" : "");
    if (done) ctrl_beep(c);
}

void pmpro_ctrl_set_key(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                        const uint8_t new_key[6])
{
    if (!pmpro_ctrl_ensure_ready(c, cb)) return;
    int nsec = hf_detect_sectors(c);
    emit_log(cb, PMPRO_LOG_HF, 1,
             "Writing new key to %d sector trailers…", nsec);
    int done = 0, needB = 0;
    for (int s = 0; s < nsec; s++) {
        uint8_t cur[256], key[6]; int type;
        if (!hf_read(c, s, cur, key, &type)) {
            emit_log(cb, PMPRO_LOG_HF, 0, "  sector %d: no key found", s);
            continue;
        }
        uint8_t out[256];
        size_t want = furui_sector_bytes(s);
        memcpy(out, cur, want - 16);
        memcpy(out + want - 16, new_key, 6);
        memcpy(out + want - 10, ACC_DEFAULT, 4);
        memcpy(out + want - 6,  new_key, 6);
        int r = hf_write(c, cb, s, out);
        tw_report(cb, s, r, "key updated");
        if (r == TW_OK) done++; else if (r == TW_DENIED) needB++;
    }
    if (done) { furui_keys_add(new_key); ctrl_beep(c); }
    emit_log(cb, PMPRO_LOG_TOAST, done > 0,
             "Updated key on %d/%d sectors%s", done, nsec,
             needB ? " - some need Key B" : "");
}

void pmpro_ctrl_set_uid(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                        const uint8_t uid[4], const uint8_t key[6])
{
    if (!pmpro_ctrl_ensure_ready(c, cb)) return;
    char detail[256];
    int ok = furui_set_uid(&c->dev, uid, key, detail, sizeof detail);
    emit_log(cb, PMPRO_LOG_HF, ok, "Set UID: %s", detail);
    emit_log(cb, PMPRO_LOG_TOAST, ok, ok ? "UID updated" : "Set UID failed");
    if (ok) ctrl_beep(c);
}

/* ---- NDEF -------------------------------------------------------------- */

static int ndef_write_sector(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                             int s, const uint8_t img[64])
{
    uint8_t out[256];
    memset(out, 0, sizeof out);
    memcpy(out, img, 64);
    int r = hf_write(c, cb, s, out);
    if (r == TW_OK) return TW_OK;
    uint8_t fmt[256];
    memset(fmt, 0, sizeof fmt);
    if (s == 0) memcpy(fmt, img, 16);
    memset(fmt + 48, 0xFF, 6);
    memcpy(fmt + 54, ACC_DEFAULT, 4);
    memset(fmt + 58, 0xFF, 6);
    if (hf_format_sector(c, cb, s, fmt) != TW_OK) return r;
    return hf_write(c, cb, s, out);
}

void pmpro_ctrl_ndef_write(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                           const uint8_t *ndef, size_t len)
{
    if (!pmpro_ctrl_ensure_ready(c, cb)) return;
    furui_keys_add(NDEF_MAD_KEY);
    furui_keys_add(NDEF_DATA_KEY);

    uint8_t block0[16]; memset(block0, 0, 16);
    uint8_t s0[256], key[6]; int type;
    int have_s0 = hf_read(c, 0, s0, key, &type);
    if (have_s0) memcpy(block0, s0, 16);

    uint8_t image[16][64]; memset(image, 0, sizeof image);
    int used = 0;
    if (ndef_to_mifare(ndef, len, block0, 16, image, &used) != 0) {
        emit_log(cb, PMPRO_LOG_RECORDS, 0,
                 "Message too large for a 1K NDEF tag (~720 bytes max).");
        emit_log(cb, PMPRO_LOG_TOAST, 0, "NDEF too large");
        return;
    }

    int mad_ok = have_s0;
    for (int s = 1; s <= used && mad_ok; s++)
        if (s0[16 + 2 * s] != 0x03 || s0[16 + 2 * s + 1] != 0xE1) mad_ok = 0;

    if (mad_ok)
        emit_log(cb, PMPRO_LOG_RECORDS, 1,
                 "Writing NDEF (%zu bytes) -> data sectors 1..%d (MAD already present)…",
                 len, used);
    else
        emit_log(cb, PMPRO_LOG_RECORDS, 1,
                 "Writing NDEF (%zu bytes) -> MAD (sector 0) + data sectors 1..%d…",
                 len, used);

    int done = 0, total = used + 1;
    for (int s = 0; s <= used; s++) {
        if (s == 0 && mad_ok) {
            emit_log(cb, PMPRO_LOG_RECORDS, 1,
                     "  sector 0: MAD already present — kept");
            done++;
            continue;
        }
        int r = ndef_write_sector(c, cb, s, image[s]);
        if (r == TW_OK) {
            emit_log(cb, PMPRO_LOG_RECORDS, 1, "  sector %d: %s written",
                     s, s == 0 ? "MAD" : "NDEF data");
            done++;
        } else if (r == TW_NOKEY) {
            emit_log(cb, PMPRO_LOG_RECORDS, 0,
                     "  sector %d: no working key (unknown/unrecoverable)", s);
        } else if (s == 0) {
            emit_log(cb, PMPRO_LOG_RECORDS, 0,
                     "  sector 0 (MAD): write rejected — block 0 is read-only "
                     "on a genuine card. Use a magic (gen2/CUID) card, or an already NDEF-formatted card.");
        } else {
            emit_log(cb, PMPRO_LOG_RECORDS, 0,
                     "  sector %d: write rejected — trailer needs Key B", s);
        }
    }
    if (done) ctrl_beep(c);
    if (done == total)
        emit_log(cb, PMPRO_LOG_RECORDS, 1,
                 "Wrote %d/%d sectors. Tap the card with an Android phone to read it.",
                 done, total);
    else
        emit_log(cb, PMPRO_LOG_RECORDS, 0, "Wrote %d/%d sectors.", done, total);
    emit_log(cb, PMPRO_LOG_TOAST, done == total,
             "NDEF written (%d/%d)", done, total);
}

void pmpro_ctrl_ndef_read(pmpro_ctrl *c, const pmpro_ui_cb *cb)
{
    if (!pmpro_ctrl_ensure_ready(c, cb)) return;
    furui_keys_add(NDEF_MAD_KEY);
    furui_keys_add(NDEF_DATA_KEY);
    uint8_t image[16][64]; memset(image, 0, sizeof image);
    for (int s = 0; s < 16; s++) {
        uint8_t cur[256], key[6]; int type;
        if (hf_read(c, s, cur, key, &type)) memcpy(image[s], cur, 64);
    }
    uint8_t ndef[NDEF_MAX_MESSAGE];
    int nl = mifare_to_ndef((const uint8_t *)image, 16, ndef, sizeof ndef);
    if (nl < 0) {
        emit_log(cb, PMPRO_LOG_RECORDS, 0,
                 "No NDEF message found — the card isn't NDEF-formatted (or its keys are unknown).");
        emit_log(cb, PMPRO_LOG_TOAST, 0, "No NDEF found");
        return;
    }
    ndef_message m;
    if (ndef_decode(ndef, (size_t)nl, &m) < 0) {
        emit_log(cb, PMPRO_LOG_RECORDS, 0,
                 "Found an NDEF TLV (%d bytes) but it didn't parse.", nl);
        return;
    }
    emit_log(cb, PMPRO_LOG_RECORDS, 1, "Read NDEF: %d record(s), %d bytes:", m.n, nl);
    for (int i = 0; i < m.n; i++) {
        char d[NDEF_MAX_PAYLOAD + 128];
        ndef_record_describe(&m.rec[i], d, sizeof d);
        emit_log(cb, PMPRO_LOG_RECORDS, 1, "  [%d] %s", i, d);
    }
    if (m.n > 0) {
        emit_rec_load(cb, &m.rec[0]);
        emit_log(cb, PMPRO_LOG_RECORDS, 1, m.n > 1
                 ? "  -> loaded record [0] into the builder above (%d more not loaded) — edit and Write to update."
                 : "  -> loaded into the builder above — edit and Write to card to update it.",
                 m.n - 1);
    }
    emit_log(cb, PMPRO_LOG_TOAST, 1, "Read %d NDEF record(s)", m.n);
    ctrl_beep(c);
}

/* ---- Crack, Autopwn, Sniff, Raw ---------------------------------------- */

void pmpro_ctrl_crack(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                      uint8_t block, uint8_t type, int mode)
{
    if (!pmpro_ctrl_ensure_ready(c, cb)) return;
    uint8_t found[6];
    const char *kt = type ? "B" : "A";
    if (mode == 3) {
        emit_log(cb, PMPRO_LOG_CRACK, 1,
                 "Nested: finding a foothold key + collecting nonces for block %d (key %s)…",
                 block, kt);
        char log[256];
        int ok = furui_nested_auto(&c->dev, block, type, found, log, sizeof log);
        emit_log(cb, PMPRO_LOG_CRACK, ok, "  %s", log);
        if (ok) {
            emit_log(cb, PMPRO_LOG_CRACK, 1,
                     "  KEY %s: %02x%02x%02x%02x%02x%02x", kt,
                     found[0], found[1], found[2], found[3], found[4], found[5]);
            ctrl_beep(c);
        }
    } else if (mode == 2) {
        emit_log(cb, PMPRO_LOG_CRACK, 1,
                 "Hardnested: scanning sectors for a foothold key + attacking block %d (key %s)…",
                 block, kt);
        char log[256];
        int ok = furui_hardnested_auto(&c->dev, block, type, found, log, sizeof log);
        emit_log(cb, PMPRO_LOG_CRACK, ok, "  %s", log);
        if (ok) {
            furui_keys_add(found);
            emit_log(cb, PMPRO_LOG_CRACK, 1,
                     "  KEY %s: %02x%02x%02x%02x%02x%02x", kt,
                     found[0], found[1], found[2], found[3], found[4], found[5]);
            ctrl_beep(c);
        }
    } else if (mode == 1) {
        char st[256];
        emit_log(cb, PMPRO_LOG_CRACK, 1,
                 "Darkside on block %d (key %s) — collecting nonces…", block, kt);
        int ok = furui_darkside(&c->dev, block, type, found, st, sizeof st);
        emit_log(cb, PMPRO_LOG_CRACK, ok, "  %s", st);
        if (ok) {
            emit_log(cb, PMPRO_LOG_CRACK, 1,
                     "  KEY %s: %02x%02x%02x%02x%02x%02x", kt,
                     found[0], found[1], found[2], found[3], found[4], found[5]);
            ctrl_beep(c);
        }
    } else {
        emit_log(cb, PMPRO_LOG_CRACK, 1,
                 "Dictionary check on block %d (key %s)…", block, kt);
        int ok = furui_dict_attack(&c->dev, block, type, found);
        if (ok) {
            emit_log(cb, PMPRO_LOG_CRACK, 1,
                     "  KEY FOUND %s: %02x%02x%02x%02x%02x%02x", kt,
                     found[0], found[1], found[2], found[3], found[4], found[5]);
            ctrl_beep(c);
        } else {
            emit_log(cb, PMPRO_LOG_CRACK, 0,
                     "  no dictionary key authenticates this block");
        }
    }
}

static void autopwn_prog(const char *msg, void *u)
{
    const pmpro_ui_cb *cb = u;
    emit_log(cb, PMPRO_LOG_CRACK, 1, "  %s", msg);
}

void pmpro_ctrl_autopwn(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                        const char *mfd_path)
{
    if (!pmpro_ctrl_ensure_ready(c, cb)) return;
    emit_log(cb, PMPRO_LOG_CRACK, 1,
             "Autopwn -> %s : dictionary + nested across every sector, then dumping card…",
             mfd_path);
    char log[256];
    int ok = furui_autopwn(&c->dev, mfd_path, autopwn_prog, (void *)cb,
                           log, sizeof log);
    emit_log(cb, PMPRO_LOG_CRACK, ok, "%s", log);
    if (ok) ctrl_beep(c);
}

void pmpro_ctrl_sniff(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                      const uint8_t uid[4], bool solve)
{
    if (!pmpro_ctrl_ensure_ready(c, cb)) return;
    if (!solve) {
        char uh[16];
        pmpro_hex(uid, 4, uh, sizeof uh);
        int ok = furui_sniff_start(&c->dev, uid, 0x0004, 0x08);
        emit_log(cb, PMPRO_LOG_CRACK, ok,
                 ok ? "Reader sniff armed for UID %s — present the reader, then click Sniff solve"
                    : "Reader sniff start failed (cmd 26 rejected)", uh);
        emit_log(cb, PMPRO_LOG_TOAST, ok, ok ? "Sniff armed" : "Sniff start failed");
        if (ok) ctrl_beep(c);
    } else {
        uint8_t found[6]; char st[256];
        int ok = furui_sniff_solve(&c->dev, uid, found, st, sizeof st);
        emit_log(cb, PMPRO_LOG_CRACK, ok, "Sniff solve: %s", st);
        if (ok) {
            furui_keys_add(found);
            emit_log(cb, PMPRO_LOG_CRACK, 1,
                     "  KEY: %02x%02x%02x%02x%02x%02x (added to dictionary)",
                     found[0], found[1], found[2], found[3], found[4], found[5]);
            ctrl_beep(c);
        }
        emit_log(cb, PMPRO_LOG_TOAST, ok,
                 ok ? "Sniff key recovered" : "Sniff solve failed");
    }
}

void pmpro_ctrl_raw(pmpro_ctrl *c, const pmpro_ui_cb *cb,
                    const uint8_t *payload, size_t len)
{
    if (!pmpro_ctrl_ensure_ready(c, cb)) return;
    uint8_t resp[FURUI_MAXMSG];
    size_t r = furui_exec(&c->dev, payload, len, resp, sizeof resp, 2000);
    char hbuf[256];
    pmpro_hex(payload, len, hbuf, sizeof hbuf);
    emit_log(cb, PMPRO_LOG_CONSOLE, 1, "TX %s", hbuf);
    if (r) {
        pmpro_hex(resp, r < 60 ? r : 60, hbuf, sizeof hbuf);
        emit_log(cb, PMPRO_LOG_CONSOLE, r >= 3 && resp[2] == 1,
                 "RX(dec) [%zu] %s", r, hbuf);
    } else {
        emit_log(cb, PMPRO_LOG_CONSOLE, 0, "RX: (no response)");
    }
}
