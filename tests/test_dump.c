/* test_dump.c — unit tests for the non-crypto logic: dump round-trip,
 * value-block detection, card-type mapping, access-condition decode. */
#include "dump.h"
#include "protocol.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int fails = 0;
#define CHECK(cond, msg) do { \
    if (cond) { printf("ok   - %s\n", msg); } \
    else      { printf("FAIL - %s\n", msg); fails++; } } while (0)

static void tmp_path(const char *name, char *out, size_t cap)
{
    const char *dir = getenv("TMPDIR");
    if (!dir || !*dir) dir = getenv("TEMP");
    if (!dir || !*dir) dir = getenv("TMP");
#ifdef _WIN32
    if (!dir || !*dir) dir = ".";
    const char sep = '\\';
#else
    if (!dir || !*dir) dir = "/tmp";
    const char sep = '/';
#endif
    size_t len = strlen(dir);
    if (len > 0 && (dir[len - 1] == '/' || dir[len - 1] == '\\'))
        snprintf(out, cap, "%s%s", dir, name);
    else
        snprintf(out, cap, "%s%c%s", dir, sep, name);
}

int main(void)
{
    /* ---- value block detection ---- */
    unsigned char vb[16] = {0x0a,0,0,0, 0xf5,0xff,0xff,0xff, 0x0a,0,0,0, 0x05,0xfa,0x05,0xfa};
    int32_t val = 0; uint8_t addr = 0;
    CHECK(pmpro_value_block(vb, &val, &addr) && val == 10 && addr == 5,
          "value block decoded (value=10, addr=5)");
    unsigned char nvb[16] = {0}; nvb[0] = 1;          /* not a value block */
    CHECK(!pmpro_value_block(nvb, NULL, NULL), "non-value block rejected");
    unsigned char zero[16] = {0};
    CHECK(!pmpro_value_block(zero, NULL, NULL), "all-zero block is not a value block");

    /* ---- card type ---- */
    int sec = -1;
    CHECK(strstr(pmpro_card_type(0x08, 0x0004, 4, &sec), "1K") && sec == 16, "SAK 08 -> 1K/16");
    CHECK(strstr(pmpro_card_type(0x18, 0x0002, 4, &sec), "4K") && sec == 40, "SAK 18 -> 4K/40");
    CHECK(strstr(pmpro_card_type(0x00, 0x0044, 7, NULL), "Ultralight"), "SAK 00 -> Ultralight");

    /* ---- access-condition decode (transport FF 07 80) ---- */
    unsigned char tr[16] = {0xff,0xff,0xff,0xff,0xff,0xff, 0xff,0x07,0x80,0x69,
                            0xff,0xff,0xff,0xff,0xff,0xff};
    char acs[256];
    pmpro_decode_acs(tr, acs, sizeof acs);
    CHECK(strstr(acs, "blk0 rd A|B wr A|B") != NULL, "transport data blocks rd/wr A|B");
    CHECK(strstr(acs, "trailer transport") != NULL, "transport trailer decoded");

    /* ---- access-bits safety validator ---- */
    char why[128];
    CHECK(pmpro_valid_access_bits(tr, why, sizeof why) == 1, "valid transport access bits accepted");
    unsigned char bad_tr[16]; memcpy(bad_tr, tr, 16);
    bad_tr[6] ^= 0x01; /* corrupt inverted C1 nibble */
    CHECK(pmpro_valid_access_bits(bad_tr, why, sizeof why) == 0 && why[0] != '\0',
          "corrupted access bits rejected");

    /* ---- LF EM4100 input parser (fob hi,lo / cust:card / decimal / hex) ---- */
    unsigned char lf6[6];
    CHECK(pmpro_parse_em4100_input("00328,00082", lf6) &&
          lf6[0] == 0x01 && lf6[1] == 0x00 && lf6[2] == 0x01 && lf6[3] == 0x48 && lf6[4] == 0x00 && lf6[5] == 0x52,
          "EM4100 fob '00328,00082' -> 01 00 01 48 00 52");
    CHECK(pmpro_parse_em4100_input("192:2765357130", lf6) &&
          lf6[1] == 0xc0 && lf6[2] == 0xa4 && lf6[3] == 0xd4 && lf6[4] == 0x00 && lf6[5] == 0x4a,
          "EM4100 '192:2765357130' -> 01 c0 a4 d4 00 4a");
    CHECK(!pmpro_parse_em4100_input("not-a-tag", lf6), "invalid EM4100 input rejected");

    /* ---- HID Wiegand-26 encode/decode round-trip ---- */
    unsigned char hid12[12];
    uint8_t fc = 0; uint16_t cn = 0;
    CHECK(pmpro_encode_hid_wiegand26(123, 45678, hid12) &&
          pmpro_decode_hid_wiegand26(hid12, sizeof hid12, &fc, &cn) &&
          fc == 123 && cn == 45678,
          "HID Wiegand-26 FC=123 CN=45678 round-trips");

    /* ---- dump text round-trip (one 64-byte sector: 3 data + trailer) ---- */
    pmpro_dump d; pmpro_dump_init(&d);
    snprintf(d.uid, sizeof d.uid, "73 9e 70 62");
    pmpro_dump_add_block(&d,
        "00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff "
        "10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f "
        "20 21 22 23 24 25 26 27 28 29 2a 2b 2c 2d 2e 2f "
        "a0 a1 a2 a3 a4 a5 ff 07 80 69 b0 b1 b2 b3 b4 b5");
    char err[128], p_pmdump[512], p_mfd[512], p_mfd2[512], p_keys[512];
    tmp_path("_pmpro_test.pmdump", p_pmdump, sizeof p_pmdump);
    tmp_path("_pmpro_test.mfd",    p_mfd,    sizeof p_mfd);
    tmp_path("_pmpro_test2.mfd",   p_mfd2,   sizeof p_mfd2);
    tmp_path("_pmpro_test.keys",   p_keys,   sizeof p_keys);

    CHECK(pmpro_dump_save(&d, p_pmdump, err, sizeof err), "save .pmdump");
    pmpro_dump d2;
    CHECK(pmpro_dump_load(&d2, p_pmdump, err, sizeof err) &&
          d2.n_blocks == 1 && strcmp(d2.blocks[0], d.blocks[0]) == 0,
          "load .pmdump round-trips the sector");

    /* ---- .mfd (raw) round-trip ---- */
    unsigned char raw[1024];
    for (int i = 0; i < 1024; i++) raw[i] = (unsigned char)i;
    FILE *f = fopen(p_mfd, "wb");
    CHECK(f != NULL, "create temp .mfd");
    if (f) { fwrite(raw, 1, 1024, f); fclose(f); }
    pmpro_dump dm;
    CHECK(pmpro_dump_load(&dm, p_mfd, err, sizeof err) && dm.n_blocks == 16,
          "load 1K .mfd -> 16 sectors");
    CHECK(pmpro_dump_save_mfd(&dm, p_mfd2, err, sizeof err), "export .mfd");
    FILE *g = fopen(p_mfd2, "rb");
    unsigned char back[1024] = {0};
    size_t rd = g ? fread(back, 1, sizeof back, g) : 0;
    if (g) fclose(g);
    CHECK(rd == 1024 && memcmp(raw, back, 1024) == 0, ".mfd export is byte-identical");

    /* ---- .keys export (keyA a0a1a2a3a4a5 + keyB b0b1b2b3b4b5) ---- */
    int nk = pmpro_dump_save_keys(&d, p_keys, err, sizeof err);
    CHECK(nk == 2, ".keys export wrote 2 unique keys (keyA + keyB)");

    remove(p_pmdump);
    remove(p_mfd);
    remove(p_mfd2);
    remove(p_keys);

    /* ---- 4K .mfd + .pmdump round-trip (40 sectors; sectors 32..39 are 256 B) ---- */
    unsigned char raw4k[4096];
    for (int i = 0; i < 4096; i++)
        raw4k[i] = (unsigned char)((i * 13 + 7) & 0xff);
    FILE *f4 = fopen(p_mfd, "wb");
    CHECK(f4 != NULL, "create temp 4K .mfd");
    if (f4) { fwrite(raw4k, 1, sizeof raw4k, f4); fclose(f4); }

    pmpro_dump d4k, d4k_text;
    CHECK(pmpro_dump_load(&d4k, p_mfd, err, sizeof err) && d4k.n_blocks == 40,
          "load 4K .mfd -> 40 sectors");
    CHECK(strlen(d4k.blocks[39]) == 256 * 3 - 1,
          "4K sector 39 preserves full 256 bytes (767 hex chars, not truncated)");
    CHECK(pmpro_dump_save(&d4k, p_pmdump, err, sizeof err) &&
          pmpro_dump_load(&d4k_text, p_pmdump, err, sizeof err) &&
          d4k_text.n_blocks == 40 &&
          strcmp(d4k_text.blocks[39], d4k.blocks[39]) == 0,
          "4K .pmdump text save/load round-trips 256-byte sectors");
    CHECK(pmpro_dump_set_block(&d4k_text, 39, d4k.blocks[39]),
          "pmpro_dump_set_block accepts 256-byte 4K sector");
    CHECK(pmpro_dump_save_mfd(&d4k_text, p_mfd2, err, sizeof err),
          "export 4K .mfd");
    FILE *g4 = fopen(p_mfd2, "rb");
    unsigned char back4k[4096] = {0};
    size_t rd4 = g4 ? fread(back4k, 1, sizeof back4k, g4) : 0;
    if (g4) fclose(g4);
    CHECK(rd4 == 4096 && memcmp(raw4k, back4k, 4096) == 0,
          "4K .mfd export is byte-identical across all 4096 bytes");

    remove(p_pmdump);
    remove(p_mfd);
    remove(p_mfd2);

    printf("\n%s\n", fails ? "*** DUMP TESTS FAILED ***" : "*** DUMP TESTS PASS ***");
    return fails ? 1 : 0;
}
