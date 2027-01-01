/* test_protocol.c — unit tests for Furui RC4 cipher, CRC-16/CCITT, packet
 * framing, multi-report pack/unpack, and corrupted-CRC frame rejection. */
#include "furui.h"
#include "session.h"
#include <stdio.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, msg) do { \
    if (cond) { printf("ok   - %s\n", msg); } \
    else      { printf("FAIL - %s\n", msg); fails++; } } while (0)

int main(void)
{
    /* ---- hardware-verified CRC-16/CCITT vector (cmd 06 reply) ---- */
    const uint8_t hw_reply[12] = {0x0c, 0x00, 0,0,0,0,0,0,0,0, 0x7e, 0xe7};
    CHECK(furui_crc16(0, hw_reply, 10) == 0xe77e,
          "CRC-16/CCITT matches live FR-RATEL reply vector (0xe77e)");
    CHECK(furui_verify_frame(hw_reply, sizeof hw_reply) == 1,
          "furui_verify_frame accepts valid hardware frame");

    uint8_t corrupt[12];
    memcpy(corrupt, hw_reply, sizeof corrupt);
    corrupt[5] ^= 0x01;
    CHECK(furui_verify_frame(corrupt, sizeof corrupt) == 0,
          "furui_verify_frame rejects bit-flipped payload");

    memcpy(corrupt, hw_reply, sizeof corrupt);
    corrupt[0] = 20; /* claims 20 bytes when only 12 received */
    CHECK(furui_verify_frame(corrupt, sizeof corrupt) == 0,
          "furui_verify_frame rejects truncated/overlong length header");

    /* ---- multi-report pack -> unpack -> verify round-trip (4K 256-byte sector) ---- */
    uint8_t payload[271];
    for (size_t i = 0; i < sizeof payload; i++)
        payload[i] = (uint8_t)(i * 37u + 11u);

    uint8_t wire[512];
    size_t wlen = furui_pack(payload, sizeof payload, wire);
    CHECK(wlen == 320 && (wlen % 64) == 0, "271-byte payload packs to 5x64 = 320 bytes");

    uint8_t probe[64];
    memcpy(probe, wire, 64);
    uint16_t peek_len = furui_decrypt_report(probe);
    CHECK(peek_len == sizeof payload + 4, "first-report length peek matches framed total");

    uint16_t total = furui_unpack(wire, wlen);
    CHECK(total == sizeof payload + 4, "full-stream unpack returns framed length");
    CHECK(furui_verify_frame(wire, wlen) == 1, "unpacked multi-report frame passes CRC-16");
    CHECK(memcmp(wire + 2, payload, sizeof payload) == 0, "unpacked payload is byte-identical");

    /* ---- Mifare Classic 1K / 4K sector addressing helpers ---- */
    CHECK(furui_sector_first_block(0) == 0 && furui_sector_bytes(0) == 64,
          "sector 0 -> block 0, 64 bytes");
    CHECK(furui_sector_first_block(31) == 124 && furui_sector_bytes(31) == 64,
          "sector 31 -> block 124, 64 bytes");
    CHECK(furui_sector_first_block(32) == 128 && furui_sector_bytes(32) == 256,
          "4K sector 32 -> block 128, 256 bytes");
    CHECK(furui_sector_first_block(39) == 240 && furui_sector_bytes(39) == 256,
          "4K sector 39 -> block 240, 256 bytes");

    printf("\n%s\n", fails ? "*** PROTOCOL TESTS FAILED ***" : "*** PROTOCOL TESTS PASS ***");
    return fails ? 1 : 0;
}
