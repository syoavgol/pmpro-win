#include "protocol.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

char *pmpro_hex(const unsigned char *data, size_t len, char *out, size_t n)
{
    size_t pos = 0;
    out[0] = '\0';
    for (size_t i = 0; i < len && pos + 3 < n; ++i)
        pos += (size_t)snprintf(out + pos, n - pos, i ? " %02x" : "%02x",
                                data[i]);
    return out;
}

char *pmpro_ascii(const unsigned char *data, size_t len, char *out, size_t n)
{
    size_t i = 0;
    for (; i < len && i + 1 < n; ++i) {
        unsigned char b = data[i];
        out[i] = (b >= 32 && b < 127) ? (char)b : '.';
    }
    out[i] = '\0';
    return out;
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int pmpro_parse_hex(const char *text, unsigned char *buf, size_t n)
{
    size_t count = 0;
    const char *p = text;
    while (*p) {
        while (*p && (isspace((unsigned char)*p) || *p == ',' ||
                      (*p == '0' && (p[1] == 'x' || p[1] == 'X'))))
            p += (*p == '0' && (p[1] == 'x' || p[1] == 'X')) ? 2 : 1;
        if (!*p)
            break;
        int hi = hexval(*p++);
        if (hi < 0)
            return -1;
        int lo = hexval(*p);
        if (lo < 0) {
            /* single hex digit token -> treat as low nibble */
            if (count >= n) return -1;
            buf[count++] = (unsigned char)hi;
            continue;
        }
        p++;
        if (count >= n)
            return -1;
        buf[count++] = (unsigned char)((hi << 4) | lo);
    }
    return (int)count;
}

bool pmpro_decode_em4100(const unsigned char *id_bytes, size_t len,
                         em4100_info *out)
{
    if (len < 5)
        return false;
    const unsigned char *p = id_bytes + (len - 5);
    out->customer = p[0];
    out->card_number = ((uint32_t)p[1] << 24) | ((uint32_t)p[2] << 16) |
                       ((uint32_t)p[3] << 8) | p[4];
    pmpro_hex(p, 5, out->hex, sizeof out->hex);
    snprintf(out->fob_text, sizeof out->fob_text, "%05u,%05u",
             (out->card_number >> 16) & 0xffff, out->card_number & 0xffff);
    return true;
}

void pmpro_decode_uid(const unsigned char *uid, size_t len, uid_info *out)
{
    pmpro_hex(uid, len, out->uid, sizeof out->uid);
    out->uid_len = (int)len;
}

const char *pmpro_card_type(uint8_t sak, uint16_t atqa, int uid_len, int *sectors)
{
    int s = 0;
    const char *t;
    switch (sak) {
    case 0x00:
        /* Ultralight/NTAG family — the device can't tell the variants apart
         * (would need GET_VERSION), so name the family. */
        t = (atqa == 0x0044) ? "Mifare Ultralight / NTAG (family)"
                             : "Mifare Ultralight";
        break;
    case 0x08: t = "Mifare Classic 1K (S50)"; s = 16; break;
    case 0x09: t = "Mifare Mini";             s = 5;  break;
    case 0x18: t = "Mifare Classic 4K (S70)"; s = 40; break;
    case 0x10: t = "Mifare Plus 2K (SL2)";    s = 32; break;
    case 0x11: t = "Mifare Plus 4K (SL2)";    s = 40; break;
    case 0x20:
        /* ISO14443-4: DESFire vs Plus-SL3 — ATQA 0x0344 is the DESFire family. */
        t = (atqa == 0x0344) ? "Mifare DESFire / DESFire EV1"
                             : "Mifare Plus (SL3) / DESFire";
        break;
    case 0x28: t = "JCOP / SmartMX (Classic emulation)"; s = 16; break;
    case 0x38: t = "SmartMX (Classic 4K emulation)";     s = 40; break;
    case 0x88: t = "Infineon Mifare Classic 1K";         s = 16; break;
    default:
        if      (atqa == 0x0004) { t = "Mifare Classic 1K (S50)"; s = 16; }
        else if (atqa == 0x0002) { t = "Mifare Classic 4K (S70)"; s = 40; }
        else if (atqa == 0x0044) { t = "Mifare Ultralight / NTAG (family)"; }
        else if (atqa == 0x0344) { t = "Mifare DESFire"; }
        else                       t = "Unknown ISO14443A";
        break;
    }
    /* A 7-byte UID on a "1K/4K" SAK usually means a Plus/EV1 in Classic mode,
     * but the name stays correct; uid_len is only a hint and kept for callers. */
    (void)uid_len;
    if (sectors) *sectors = s;
    return t;
}

int pmpro_value_block(const unsigned char b[16], int32_t *value, uint8_t *addr)
{
    if (memcmp(b, b + 8, 4) != 0)
        return 0;
    for (int i = 0; i < 4; i++)
        if ((unsigned char)~b[i] != b[4 + i])
            return 0;
    if (b[12] != b[14] || b[13] != b[15] || (unsigned char)~b[12] != b[13])
        return 0;
    if (value)
        *value = (int32_t)((uint32_t)b[0] | (uint32_t)b[1] << 8 |
                           (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24);
    if (addr)
        *addr = b[12];
    return 1;
}

void pmpro_decode_acs(const unsigned char tr[16], char *out, size_t n)
{
    uint8_t b7 = tr[7], b8 = tr[8];
    /* data-block access by (C1<<2|C2<<1|C3) */
    static const char *db[8] = {
        "rd A|B wr A|B",            /* 000 transport */
        "rd A|B dec A|B (value)",   /* 001 */
        "rd A|B wr never",          /* 010 read-only */
        "rd B wr B",                /* 011 */
        "rd A|B wr B",              /* 100 */
        "rd B wr never",            /* 101 */
        "rd A|B wr B inc/dec",      /* 110 */
        "no access",                /* 111 */
    };
    /* trailer access by (C1<<2|C2<<1|C3) — keyB visibility + who writes keys */
    static const char *tb[8] = {
        "keyB readable; A writes keys",       /* 000 */
        "transport; A writes keys+AC; keyB readable", /* 001 */
        "keyB readable; keys locked",         /* 010 */
        "B writes keys+AC",                   /* 011 */
        "A reads AC; B writes keys",          /* 100 */
        "AB read AC; B writes AC",            /* 101 */
        "AB read AC; B writes keys+AC",       /* 110 */
        "keys locked (no write)",             /* 111 */
    };
    int c[4];
    for (int i = 0; i < 4; i++)
        c[i] = (((b7 >> (4 + i)) & 1) << 2) | (((b8 >> i) & 1) << 1) | ((b8 >> (4 + i)) & 1);
    snprintf(out, n, "blk0 %s; blk1 %s; blk2 %s; trailer %s",
             db[c[0]], db[c[1]], db[c[2]], tb[c[3]]);
}

int pmpro_valid_access_bits(const unsigned char tr[16], char *reason, size_t cap)
{
    uint8_t b6 = tr[6], b7 = tr[7], b8 = tr[8];
    uint8_t nc1 = (uint8_t)((~b6) & 0x0F);
    uint8_t nc2 = (uint8_t)((~b6 >> 4) & 0x0F);
    uint8_t nc3 = (uint8_t)((~b7) & 0x0F);
    uint8_t c1  = (uint8_t)((b7 >> 4) & 0x0F);
    uint8_t c2  = (uint8_t)(b8 & 0x0F);
    uint8_t c3  = (uint8_t)((b8 >> 4) & 0x0F);

    if (nc1 != c1 || nc2 != c2 || nc3 != c3) {
        if (reason && cap)
            snprintf(reason, cap,
                     "invalid Mifare access bits (%02x %02x %02x) — inverted C1/C2/C3 "
                     "bits do not match (writing would permanently brick this sector)",
                     b6, b7, b8);
        return 0;
    }
    if (reason && cap) reason[0] = '\0';
    return 1;
}

bool pmpro_parse_em4100_input(const char *text, unsigned char out6[6])
{
    if (!text) return false;
    while (*text && isspace((unsigned char)*text)) text++;
    if (!*text) return false;

    /* 1) "hi,lo" fob text (e.g. "00328,00082") */
    const char *comma = strchr(text, ',');
    if (comma) {
        char *e1 = NULL, *e2 = NULL;
        unsigned long hi = strtoul(text, &e1, 10);
        unsigned long lo = strtoul(comma + 1, &e2, 10);
        if (e1 == comma && e2 != comma + 1 && hi <= 0xFFFFul && lo <= 0xFFFFul) {
            out6[0] = 0x01;
            out6[1] = 0x00;
            out6[2] = (unsigned char)((hi >> 8) & 0xFF);
            out6[3] = (unsigned char)(hi & 0xFF);
            out6[4] = (unsigned char)((lo >> 8) & 0xFF);
            out6[5] = (unsigned char)(lo & 0xFF);
            return true;
        }
    }

    /* 2) "customer:card32" (e.g. "192:2765357130") */
    const char *colon = strchr(text, ':');
    if (colon) {
        char *e1 = NULL, *e2 = NULL;
        unsigned long cust = strtoul(text, &e1, 10);
        unsigned long card = strtoul(colon + 1, &e2, 10);
        if (e1 == colon && e2 != colon + 1 && cust <= 0xFFul && card <= 0xFFFFFFFFul) {
            out6[0] = 0x01;
            out6[1] = (unsigned char)cust;
            out6[2] = (unsigned char)((card >> 24) & 0xFF);
            out6[3] = (unsigned char)((card >> 16) & 0xFF);
            out6[4] = (unsigned char)((card >> 8) & 0xFF);
            out6[5] = (unsigned char)(card & 0xFF);
            return true;
        }
    }

    /* 3) Pure 10-digit decimal card number (e.g. "0001234567") */
    size_t len = strlen(text);
    while (len > 0 && isspace((unsigned char)text[len - 1])) len--;
    bool all_digits = (len == 10);
    for (size_t i = 0; i < len && all_digits; i++)
        if (text[i] < '0' || text[i] > '9') all_digits = false;
    if (all_digits) {
        unsigned long long v = strtoull(text, NULL, 10);
        if (v <= 0xFFFFFFFFull) {
            out6[0] = 0x01;
            out6[1] = 0x00;
            out6[2] = (unsigned char)((v >> 24) & 0xFF);
            out6[3] = (unsigned char)((v >> 16) & 0xFF);
            out6[4] = (unsigned char)((v >> 8) & 0xFF);
            out6[5] = (unsigned char)(v & 0xFF);
            return true;
        }
    }

    /* 4) Raw hex: 6 bytes ([freq][5-byte ID]) or 5 bytes ([5-byte ID]) */
    unsigned char raw[8];
    int n = pmpro_parse_hex(text, raw, sizeof raw);
    if (n == 6) {
        memcpy(out6, raw, 6);
        if (out6[0] == 0x00) out6[0] = 0x01;
        return true;
    }
    if (n == 5) {
        out6[0] = 0x01;
        memcpy(out6 + 1, raw, 5);
        return true;
    }
    return false;
}

static int parity13(uint32_t v)
{
    int p = 0;
    for (int i = 0; i < 13; i++)
        p ^= (int)((v >> i) & 1u);
    return p;
}

bool pmpro_decode_hid_wiegand26(const unsigned char *data, size_t len,
                                uint8_t *fc_out, uint16_t *cn_out)
{
    if (!data || len < 4)
        return false;
    /* Standard 26-bit H10301 sits in the low 26 bits of the trailing 4 bytes
     * (often with sentinel bit 26 = 1, i.e. 0x04000000). */
    const unsigned char *p = data + (len - 4);
    uint32_t w = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                 ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
    uint32_t bits26 = w & 0x03FFFFFFu;
    if (bits26 == 0)
        return false;
    int ep = parity13((bits26 >> 13) & 0x1FFFu);
    int op = parity13(bits26 & 0x1FFFu);
    if (ep != 0 || op != 1)
        return false;
    if (fc_out) *fc_out = (uint8_t)((bits26 >> 17) & 0xFFu);
    if (cn_out) *cn_out = (uint16_t)((bits26 >> 1) & 0xFFFFu);
    return true;
}

bool pmpro_encode_hid_wiegand26(uint8_t fc, uint16_t cn, unsigned char out12[12])
{
    if (!out12) return false;
    memset(out12, 0, 12);
    uint32_t body = ((uint32_t)fc << 17) | ((uint32_t)cn << 1);
    int ep = parity13((body >> 13) & 0x1FFFu);
    int op = parity13(body & 0x1FFFu) ^ 1;
    uint32_t w = 0x04000000u | body | ((uint32_t)ep << 25) | (uint32_t)op;
    out12[8]  = (unsigned char)((w >> 24) & 0xFF);
    out12[9]  = (unsigned char)((w >> 16) & 0xFF);
    out12[10] = (unsigned char)((w >> 8) & 0xFF);
    out12[11] = (unsigned char)(w & 0xFF);
    return true;
}
