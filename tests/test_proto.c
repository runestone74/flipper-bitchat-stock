#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bitchat_kbd.h"
#include "bitchat_utf8.h"
#include "bitchat_proto.h"
#include "crypto/ed25519_compact.h"

static void hex_to_bytes(const char* hex, uint8_t* out, size_t out_len) {
    for(size_t i = 0; i < out_len; i++) {
        unsigned int v = 0;
        assert(sscanf(hex + i * 2, "%2x", &v) == 1);
        out[i] = (uint8_t)v;
    }
}

/* =========================================================================
 * 1. RFC 8032 Section 7.1 Ed25519 Test Vectors (Vectors 1, 2, 3) + X25519
 * ========================================================================= */
static void test_ed25519_rfc8032(void) {
    /* Vector 1: empty message */
    {
        uint8_t seed[32], exp_pub[32], exp_sig[64], pub[32], sig[64];
        hex_to_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", seed, 32);
        hex_to_bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", exp_pub, 32);
        hex_to_bytes(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            exp_sig,
            64);
        bc_ed25519_public_key(pub, seed);
        assert(memcmp(pub, exp_pub, 32) == 0);
        bc_ed25519_sign(sig, (const uint8_t*)"", 0, seed, pub);
        assert(memcmp(sig, exp_sig, 64) == 0);
        assert(bc_ed25519_verify(sig, (const uint8_t*)"", 0, pub));
        sig[0] ^= 0x01;
        assert(!bc_ed25519_verify(sig, (const uint8_t*)"", 0, pub));
    }

    /* Vector 2: 1-byte message 0x72 */
    {
        uint8_t seed[32], exp_pub[32], exp_sig[64], pub[32], sig[64];
        uint8_t msg[1] = {0x72};
        hex_to_bytes("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", seed, 32);
        hex_to_bytes("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", exp_pub, 32);
        hex_to_bytes(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            exp_sig,
            64);
        bc_ed25519_public_key(pub, seed);
        assert(memcmp(pub, exp_pub, 32) == 0);
        bc_ed25519_sign(sig, msg, 1, seed, pub);
        assert(memcmp(sig, exp_sig, 64) == 0);
        assert(bc_ed25519_verify(sig, msg, 1, pub));
    }

    /* Vector 3: 2-byte message 0xaf82 */
    {
        uint8_t seed[32], exp_pub[32], exp_sig[64], pub[32], sig[64];
        uint8_t msg[2] = {0xaf, 0x82};
        hex_to_bytes("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7", seed, 32);
        hex_to_bytes("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", exp_pub, 32);
        hex_to_bytes(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            exp_sig,
            64);
        bc_ed25519_public_key(pub, seed);
        assert(memcmp(pub, exp_pub, 32) == 0);
        bc_ed25519_sign(sig, msg, 2, seed, pub);
        assert(memcmp(sig, exp_sig, 64) == 0);
        assert(bc_ed25519_verify(sig, msg, 2, pub));
    }

    /* X25519 RFC 7748 Section 6.1 Alice public key check */
    {
        uint8_t priv[32], pub[32], exp_pub[32];
        hex_to_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", priv, 32);
        hex_to_bytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", exp_pub, 32);
        bc_x25519_public_key(pub, priv);
        assert(memcmp(pub, exp_pub, 32) == 0);
    }

    printf("[PASS] test_ed25519_rfc8032 (+ X25519 RFC 7748)\n");
}

/* =========================================================================
 * 2. Bitchat v1 Packet, ANNOUNCE TLV, MESSAGE, LEAVE, Signature & Padding
 * ========================================================================= */
static void test_bitchat_packets(void) {
    uint8_t seed[32], noise_priv[32];
    for(int i = 0; i < 32; i++) {
        seed[i] = (uint8_t)(i + 1);
        noise_priv[i] = (uint8_t)(0xA0 + i);
    }
    BitchatIdentity id;
    bitchat_identity_init(&id, seed, noise_priv, "flipper");

    uint64_t ts = 1766473600000ULL;

    /* ANNOUNCE roundtrip + signature + TTL invariance */
    BitchatPacket ann_pkt;
    assert(bitchat_build_announce(&id, ts, &ann_pkt));
    assert(ann_pkt.has_signature);
    assert(bitchat_packet_verify(&ann_pkt, id.ed_pub));

    /* Decrementing TTL (as a relay does) must still verify! */
    ann_pkt.ttl = 3;
    assert(bitchat_packet_verify(&ann_pkt, id.ed_pub));

    /* Wire encode both unpadded and PKCS#7 padded, decode both */
    uint8_t wire[BITCHAT_MAX_PACKET_WIRE];
    size_t wlen = bitchat_packet_encode(&ann_pkt, false, wire, sizeof(wire));
    assert(wlen > 0 && wlen < 244);

    BitchatPacket dec;
    assert(bitchat_packet_decode(wire, wlen, &dec));
    assert(dec.type == BITCHAT_TYPE_ANNOUNCE);
    assert(dec.ttl == 3);
    assert(dec.timestamp_ms == ts);
    assert(memcmp(dec.sender_id, id.peer_id, BITCHAT_PEER_ID_SIZE) == 0);
    assert(bitchat_packet_verify(&dec, id.ed_pub));

    BitchatAnnounce ann;
    assert(bitchat_announce_decode(dec.payload, dec.payload_len, &ann));
    assert(strcmp(ann.nickname, "flipper") == 0);
    assert(memcmp(ann.noise_pub, id.noise_pub, 32) == 0);
    assert(memcmp(ann.sign_pub, id.ed_pub, 32) == 0);

    /* Padded wire decode */
    uint8_t pwire[BITCHAT_MAX_PACKET_WIRE];
    size_t pwlen = bitchat_packet_encode(&ann_pkt, true, pwire, sizeof(pwire));
    assert(pwlen == 256);
    assert(bitchat_packet_decode(pwire, pwlen, &dec));
    assert(bitchat_packet_verify(&dec, id.ed_pub));

    /* MESSAGE roundtrip + tamper detection */
    BitchatPacket msg_pkt;
    assert(bitchat_build_message(&id, ts + 1000, "Hello from Flipper!", &msg_pkt));
    wlen = bitchat_packet_encode(&msg_pkt, false, wire, sizeof(wire));
    assert(wlen > 0);
    assert(bitchat_packet_decode(wire, wlen, &dec));
    assert(dec.type == BITCHAT_TYPE_MESSAGE);
    assert(dec.payload_len == strlen("Hello from Flipper!"));
    assert(memcmp(dec.payload, "Hello from Flipper!", dec.payload_len) == 0);
    assert(bitchat_packet_verify(&dec, id.ed_pub));

    /* Tamper payload -> verify must fail */
    dec.payload[0] ^= 0x01;
    assert(!bitchat_packet_verify(&dec, id.ed_pub));

    /* LEAVE roundtrip */
    BitchatPacket leave_pkt;
    assert(bitchat_build_leave(&id, ts + 2000, &leave_pkt));
    wlen = bitchat_packet_encode(&leave_pkt, false, wire, sizeof(wire));
    assert(wlen > 0);
    assert(bitchat_packet_decode(wire, wlen, &dec));
    assert(dec.type == BITCHAT_TYPE_LEAVE);
    assert(dec.payload_len == 0);
    assert(bitchat_packet_verify(&dec, id.ed_pub));

    printf("[PASS] test_bitchat_packets\n");
}

/* =========================================================================
 * 3. Deduplication & Fragmentation / Reassembly & Clock Sync
 * ========================================================================= */
typedef struct {
    BitchatFragTable* tbl;
    uint64_t now_ms;
    uint8_t reassembled[BITCHAT_MAX_PACKET_WIRE];
    size_t reassembled_len;
    bool completed;
    int frag_count;
} FragTestCtx;

static bool on_frag_emit(const uint8_t* wire, size_t wire_len, void* ctx) {
    FragTestCtx* fc = (FragTestCtx*)ctx;
    assert(wire_len <= 100);
    BitchatPacket fp;
    assert(bitchat_packet_decode(wire, wire_len, &fp));
    assert(fp.type == BITCHAT_TYPE_FRAGMENT);
    fc->frag_count++;
    if(bitchat_frag_feed(
           fc->tbl, &fp, fc->now_ms, fc->reassembled, sizeof(fc->reassembled), &fc->reassembled_len)) {
        fc->completed = true;
    }
    return true;
}

static void test_dedup_frag_clock(void) {
    uint8_t seed[32] = {7}, noise[32] = {9};
    BitchatIdentity id;
    bitchat_identity_init(&id, seed, noise, "node1");

    /* Dedup */
    BitchatDedup dd;
    bitchat_dedup_init(&dd);
    BitchatPacket p1, p2;
    assert(bitchat_build_message(&id, 1766473600000ULL, "msg one", &p1));
    assert(bitchat_build_message(&id, 1766473600001ULL, "msg two", &p2));
    assert(bitchat_dedup_check_and_add(&dd, &p1) == true);
    assert(bitchat_dedup_check_and_add(&dd, &p1) == false);
    assert(bitchat_dedup_check_and_add(&dd, &p2) == true);

    /* Fragmentation & reassembly */
    char long_text[260];
    memset(long_text, 'A', 259);
    long_text[259] = '\0';
    BitchatPacket big_pkt;
    assert(bitchat_build_message(&id, 1766473605000ULL, long_text, &big_pkt));

    uint8_t big_wire[BITCHAT_MAX_PACKET_WIRE];
    size_t big_len = bitchat_packet_encode(&big_pkt, false, big_wire, sizeof(big_wire));
    assert(big_len > 300);

    BitchatFragTable ft;
    bitchat_frag_init(&ft);
    FragTestCtx fc = {.tbl = &ft, .now_ms = 1766473605000ULL};
    uint8_t fid[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    assert(bitchat_frag_split(
        id.peer_id, BITCHAT_TYPE_MESSAGE, 1766473605000ULL, fid, big_wire, big_len, 100, on_frag_emit, &fc));
    assert(fc.frag_count >= 5);
    assert(fc.completed);
    assert(fc.reassembled_len == big_len);
    assert(memcmp(fc.reassembled, big_wire, big_len) == 0);

    BitchatPacket re_dec;
    assert(bitchat_packet_decode(fc.reassembled, fc.reassembled_len, &re_dec));
    assert(bitchat_packet_verify(&re_dec, id.ed_pub));

    /* Clock sync */
    int64_t offset = 0;
    uint32_t unset_rtc = 1000; /* 1970 */
    assert(bitchat_clock_observe_peer_ts(unset_rtc, 1766473600000ULL, &offset));
    assert(bitchat_clock_now_ms(unset_rtc, offset) == 1766473600000ULL);
    assert(!bitchat_clock_observe_peer_ts(unset_rtc, 1766473605000ULL, &offset));

    printf("[PASS] test_dedup_frag_clock\n");
}

/* =========================================================================
 * 4. External Keyboard Handler (I2C CardKB + GPIO UART)
 * ========================================================================= */
static void test_external_keyboard(void) {
    BitchatKbdState kb;
    bitchat_kbd_init(&kb);
    char out[BITCHAT_KBD_MAX_LEN + 1];

    /* CardKB: ASCII typing, Backspace, Enter submit */
    assert(bitchat_kbd_feed_cardkb(&kb, 'H', out, sizeof(out)) == BitchatKbdEventChanged);
    assert(bitchat_kbd_feed_cardkb(&kb, 'i', out, sizeof(out)) == BitchatKbdEventChanged);
    assert(bitchat_kbd_feed_cardkb(&kb, '!', out, sizeof(out)) == BitchatKbdEventChanged);
    assert(bitchat_kbd_feed_cardkb(&kb, 0x08, out, sizeof(out)) == BitchatKbdEventChanged);
    assert(strcmp(kb.buf, "Hi") == 0);
    assert(bitchat_kbd_feed_cardkb(&kb, 0x0D, out, sizeof(out)) == BitchatKbdEventSubmit);
    assert(strcmp(out, "Hi") == 0);
    assert(kb.len == 0);

    /* CardKB: Escape clear + arrow keys */
    assert(bitchat_kbd_feed_cardkb(&kb, 'X', out, sizeof(out)) == BitchatKbdEventChanged);
    assert(bitchat_kbd_feed_cardkb(&kb, 0x1B, out, sizeof(out)) == BitchatKbdEventCleared);
    assert(kb.len == 0);
    assert(bitchat_kbd_feed_cardkb(&kb, BITCHAT_CARDKB_KEY_UP, out, sizeof(out)) == BitchatKbdEventScrollUp);
    assert(bitchat_kbd_feed_cardkb(&kb, BITCHAT_CARDKB_KEY_DOWN, out, sizeof(out)) == BitchatKbdEventScrollDown);
    assert(bitchat_kbd_feed_cardkb(&kb, 0x00, out, sizeof(out)) == BitchatKbdEventNone);

    /* UART: ASCII typing, 0x7F Backspace, ANSI arrow keys, ESC timeout clear, max-len clamp */
    assert(bitchat_kbd_feed_uart(&kb, 'O', out, sizeof(out)) == BitchatKbdEventChanged);
    assert(bitchat_kbd_feed_uart(&kb, 'K', out, sizeof(out)) == BitchatKbdEventChanged);
    assert(bitchat_kbd_feed_uart(&kb, 0x7F, out, sizeof(out)) == BitchatKbdEventChanged);
    assert(strcmp(kb.buf, "O") == 0);
    assert(bitchat_kbd_feed_uart(&kb, 0x1B, out, sizeof(out)) == BitchatKbdEventNone);
    assert(bitchat_kbd_feed_uart(&kb, '[', out, sizeof(out)) == BitchatKbdEventNone);
    assert(bitchat_kbd_feed_uart(&kb, 'A', out, sizeof(out)) == BitchatKbdEventScrollUp);
    assert(strcmp(kb.buf, "O") == 0);
    assert(bitchat_kbd_feed_uart(&kb, 0x1B, out, sizeof(out)) == BitchatKbdEventNone);
    assert(bitchat_kbd_uart_esc_timeout(&kb) == BitchatKbdEventCleared);
    assert(kb.len == 0);

    /* Max-length clamp */
    for(int i = 0; i < BITCHAT_KBD_MAX_LEN + 20; i++) {
        BitchatKbdEvent ev = bitchat_kbd_feed_uart(&kb, 'a', out, sizeof(out));
        if(i < BITCHAT_KBD_MAX_LEN) {
            assert(ev == BitchatKbdEventChanged);
        } else {
            assert(ev == BitchatKbdEventNone);
        }
    }
    assert(kb.len == BITCHAT_KBD_MAX_LEN);
    assert(bitchat_kbd_feed_uart(&kb, '\n', out, sizeof(out)) == BitchatKbdEventSubmit);
    assert(strlen(out) == BITCHAT_KBD_MAX_LEN);
    assert(kb.len == 0);

    printf("[PASS] test_external_keyboard\n");
}

/* =========================================================================
 * 5. BLE Advertising Budget (STM32WB 31-byte ADV_IND) & 128-bit UUID Order
 * ========================================================================= */
static void test_ble_adv_budget_and_uuids(void) {
    /* STM32WB aci_gap_set_discoverable() builds ADV_IND as:
     *   Flags (3 B) + TX Power Level (3 B) + 128-bit Service UUID (18 B) + Local Name (2 + len). */
    const size_t flags_len = 3;
    const size_t tx_power_len = 3;
    const size_t svc_uuid128_len = 1 + 1 + 16; /* len + AD_TYPE(0x07) + 16-byte UUID */
    const size_t name_chars = strlen(BITCHAT_BLE_ADV_LOCAL_NAME);
    assert(name_chars >= 1);
    const size_t name_ad_len = 1 + 1 + name_chars; /* len + AD_TYPE(0x09) + chars */
    const size_t adv_total = flags_len + tx_power_len + svc_uuid128_len + name_ad_len;
    assert(adv_total <= BITCHAT_BLE_ADV_IND_MAX_LEN);

    /* Verify exact little-endian wire order of mainnet Bitchat UUIDs:
     * Service:        F47B5E2D-4A9E-4C5A-9B3F-8E1D2C3A4B5C
     * Characteristic: A1B2C3D4-E5F6-4A5B-8C9D-0E1F2A3B4C5D */
    const uint8_t svc[16] = BITCHAT_SVC_UUID_LE;
    const uint8_t expected_svc[16] = {
        0x5C, 0x4B, 0x3A, 0x2C, 0x1D, 0x8E, 0x3F, 0x9B,
        0x5A, 0x4C, 0x9E, 0x4A, 0x2D, 0x5E, 0x7B, 0xF4,
    };
    assert(memcmp(svc, expected_svc, 16) == 0);

    const uint8_t chr[16] = BITCHAT_CHAR_UUID_LE;
    const uint8_t expected_chr[16] = {
        0x5D, 0x4C, 0x3B, 0x2A, 0x1F, 0x0E, 0x9D, 0x8C,
        0x5B, 0x4A, 0xF6, 0xE5, 0xD4, 0xC3, 0xB2, 0xA1,
    };
    assert(memcmp(chr, expected_chr, 16) == 0);

    printf("[PASS] test_ble_adv_budget_and_uuids (ADV_IND=%zu/31 B)\n", adv_total);
}

/* =========================================================================
 * 6. Inbound GATT Stream Assembler (STM32WB split writes, MTU=23/185, PKCS#7)
 * ========================================================================= */
typedef struct {
    size_t count;
    size_t lens[8];
    uint8_t frames[8][BITCHAT_MAX_PACKET_WIRE];
} StreamCapture;

static void capture_frame(const uint8_t* frame, size_t len, void* ctx) {
    StreamCapture* cap = (StreamCapture*)ctx;
    assert(cap->count < 8);
    assert(len <= BITCHAT_MAX_PACKET_WIRE);
    memcpy(cap->frames[cap->count], frame, len);
    cap->lens[cap->count] = len;
    cap->count++;
}

static void test_stream_assembler(void) {
    uint8_t ed_seed[32], noise_priv[32];
    for(int i = 0; i < 32; i++) {
        ed_seed[i] = (uint8_t)(0x31 + i);
        noise_priv[i] = (uint8_t)(0x71 + i);
    }
    BitchatIdentity id;
    bitchat_identity_init(&id, ed_seed, noise_priv, "iphone");

    BitchatPacket ann_pkt, msg_pkt;
    assert(bitchat_build_announce(&id, 1766500000100ULL, &ann_pkt));
    assert(bitchat_build_message(&id, 1766500000200ULL, "Hello from iPhone!", &msg_pkt));

    /* Case A: iOS 256-byte PKCS#7 padded ANNOUNCE + MESSAGE split as STM32WB 243 + 13 B HCI events */
    uint8_t ann_padded[512], msg_padded[512];
    size_t ann_pad_len = bitchat_packet_encode(&ann_pkt, true, ann_padded, sizeof(ann_padded));
    size_t msg_pad_len = bitchat_packet_encode(&msg_pkt, true, msg_padded, sizeof(msg_padded));
    assert(ann_pad_len == 256);
    assert(msg_pad_len == 256);

    BitchatStreamAssembler st;
    StreamCapture cap;
    bitchat_stream_init(&st);
    memset(&cap, 0, sizeof(cap));

    assert(bitchat_stream_feed(&st, ann_padded, 243, 1000, capture_frame, &cap) == 1);
    assert(bitchat_stream_feed(&st, ann_padded + 243, 13, 1005, capture_frame, &cap) == 0);
    assert(st.len == 0 && st.pad_rem == 0);

    assert(bitchat_stream_feed(&st, msg_padded, 243, 1010, capture_frame, &cap) == 1);
    assert(bitchat_stream_feed(&st, msg_padded + 243, 13, 1015, capture_frame, &cap) == 0);
    assert(st.len == 0 && st.pad_rem == 0);
    assert(cap.count == 2);

    BitchatPacket dec_ann, dec_msg;
    assert(bitchat_packet_decode(cap.frames[0], cap.lens[0], &dec_ann));
    assert(dec_ann.type == BITCHAT_TYPE_ANNOUNCE);
    BitchatAnnounce ann;
    assert(bitchat_announce_decode(dec_ann.payload, dec_ann.payload_len, &ann));
    assert(strcmp(ann.nickname, "iphone") == 0);
    assert(bitchat_packet_verify(&dec_ann, ann.sign_pub));

    assert(bitchat_packet_decode(cap.frames[1], cap.lens[1], &dec_msg));
    assert(dec_msg.type == BITCHAT_TYPE_MESSAGE);
    assert(dec_msg.payload_len == strlen("Hello from iPhone!"));
    assert(memcmp(dec_msg.payload, "Hello from iPhone!", dec_msg.payload_len) == 0);
    assert(bitchat_packet_verify(&dec_msg, ann.sign_pub));

    /* Case B: Unpadded OpenUV MESSAGE split into 20-byte MTU=23 chunks + back-to-back ANNOUNCE */
    uint8_t msg_raw[512], ann_raw[512], combined[1024];
    size_t msg_raw_len = bitchat_packet_encode(&msg_pkt, false, msg_raw, sizeof(msg_raw));
    size_t ann_raw_len = bitchat_packet_encode(&ann_pkt, false, ann_raw, sizeof(ann_raw));
    assert(msg_raw_len > 20 && msg_raw_len < 200);
    memcpy(combined, msg_raw, msg_raw_len);
    memcpy(combined + msg_raw_len, ann_raw, ann_raw_len);
    size_t total_raw = msg_raw_len + ann_raw_len;

    bitchat_stream_init(&st);
    memset(&cap, 0, sizeof(cap));
    for(size_t off = 0; off < total_raw; off += 20) {
        size_t clen = (total_raw - off > 20) ? 20 : (total_raw - off);
        bitchat_stream_feed(&st, combined + off, clen, 2000 + off, capture_frame, &cap);
    }
    assert(cap.count == 2);
    assert(cap.lens[0] == msg_raw_len);
    assert(cap.lens[1] == ann_raw_len);
    assert(st.len == 0);

    /* Case C: 1-byte PKCS#7 pad edge case (255-byte frame + 1 byte of 0x01) followed by next packet */
    char long_msg[170];
    memset(long_msg, 'A', 169);
    long_msg[169] = '\0';
    BitchatPacket edge_pkt;
    assert(bitchat_build_message(&id, 1766500000300ULL, long_msg, &edge_pkt));
    uint8_t edge_wire[512];
    size_t edge_unpadded = bitchat_packet_encode(&edge_pkt, false, edge_wire, sizeof(edge_wire));
    assert(edge_unpadded == 14 + 8 + 169 + 64); /* 255 bytes! */
    size_t edge_padded = bitchat_packet_encode(&edge_pkt, true, edge_wire, sizeof(edge_wire));
    assert(edge_padded == 256 && edge_wire[255] == 0x01);

    bitchat_stream_init(&st);
    memset(&cap, 0, sizeof(cap));
    bitchat_stream_feed(&st, edge_wire, 182, 3000, capture_frame, &cap);
    bitchat_stream_feed(&st, edge_wire + 182, 74, 3005, capture_frame, &cap);
    bitchat_stream_feed(&st, msg_raw, msg_raw_len, 3010, capture_frame, &cap);
    assert(cap.count == 2);
    assert(cap.lens[0] == 255);
    assert(cap.lens[1] == msg_raw_len);
    assert(st.len == 0);

    /* Case D: Stale partial buffer expires after BITCHAT_STREAM_TIMEOUT_MS */
    bitchat_stream_init(&st);
    memset(&cap, 0, sizeof(cap));
    bitchat_stream_feed(&st, msg_raw, 15, 4000, capture_frame, &cap);
    assert(st.len == 15);
    assert(bitchat_stream_feed(&st, msg_raw, msg_raw_len, 9000, capture_frame, &cap) == 1);
    assert(cap.count == 1 && cap.lens[0] == msg_raw_len);

    printf("[PASS] test_stream_assembler (STM32WB 243+13, MTU=23 20B, 255+1B pad, timeout)\n");
}

/* =========================================================================
 * 7. UTF-8 Swedish/Nordic Handling (Packets, Decode/Decompose, Truncate, Kbd)
 * ========================================================================= */
static void test_utf8_swedish_and_keyboard(void) {
    /* 1. UTF-8 decode & decompose for Swedish åäöÅÄÖ and Nordic/Latin-1 */
    const char* swe = "\xC3\xA5\xC3\xA4\xC3\xB6\xC3\x85\xC3\x84\xC3\x96"; /* åäöÅÄÖ */
    const uint32_t expected_cp[6] = {0x00E5, 0x00E4, 0x00F6, 0x00C5, 0x00C4, 0x00D6};
    const char expected_base[6] = {'a', 'a', 'o', 'A', 'A', 'O'};
    const BitchatDiacritic expected_diac[6] = {
        BitchatDiacriticRing,
        BitchatDiacriticUmlaut,
        BitchatDiacriticUmlaut,
        BitchatDiacriticRing,
        BitchatDiacriticUmlaut,
        BitchatDiacriticUmlaut,
    };
    const bool expected_upper[6] = {false, false, false, true, true, true};

    size_t pos = 0;
    for(size_t i = 0; i < 6; i++) {
        uint32_t cp = 0;
        size_t n = bitchat_utf8_decode(swe + pos, &cp);
        assert(n == 2);
        assert(cp == expected_cp[i]);
        BitchatGlyphDecomp d;
        assert(bitchat_utf8_decompose(cp, &d));
        assert(d.base == expected_base[i]);
        assert(d.diacritic == expected_diac[i]);
        assert(d.is_upper == expected_upper[i]);
        pos += n;
    }
    assert(swe[pos] == '\0');

    /* Invalid/overlong UTF-8 sequences must safely yield U+FFFD and advance 1 byte */
    {
        uint32_t cp = 0;
        const char bad_overlong[] = "\xC0\xAF";
        assert(bitchat_utf8_decode(bad_overlong, &cp) == 1 && cp == 0xFFFDu);
        const char bad_trunc[] = "\xC3";
        assert(bitchat_utf8_decode(bad_trunc, &cp) == 1 && cp == 0xFFFDu);
        const char bad_cont[] = "\x80";
        assert(bitchat_utf8_decode(bad_cont, &cp) == 1 && cp == 0xFFFDu);
    }

    /* 2. UTF-8 byte truncation never splits a 2-byte codepoint */
    {
        char out[16];
        /* "Hej åäö" = 4 ASCII + 6 UTF-8 bytes = 10 bytes. Truncating at 5 bytes must stop at 4 ("Hej ")! */
        const char* s = "Hej \xC3\xA5\xC3\xA4\xC3\xB6";
        size_t w = bitchat_utf8_truncate_bytes(s, 5, out, sizeof(out));
        assert(w == 4 && strcmp(out, "Hej ") == 0);
        w = bitchat_utf8_truncate_bytes(s, 6, out, sizeof(out));
        assert(w == 6 && strcmp(out, "Hej \xC3\xA5") == 0);
        w = bitchat_utf8_truncate_bytes(s, 7, out, sizeof(out));
        assert(w == 6 && strcmp(out, "Hej \xC3\xA5") == 0);
    }

    /* 3. Sanitize preserves valid UTF-8 and replaces control chars */
    {
        char msg[] = "Hall\xC3\xA5\n\x07v\xC3\xA4rlden!";
        bitchat_utf8_sanitize_inplace(msg);
        assert(strcmp(msg, "Hall\xC3\xA5  v\xC3\xA4rlden!") == 0);
    }

    /* 4. End-to-end Bitchat MESSAGE & ANNOUNCE packet encode/decode/sign/verify with UTF-8 åäöÅÄÖ */
    {
        uint8_t seed[32], noise_priv[32];
        for(int i = 0; i < 32; i++) {
            seed[i] = (uint8_t)(0x31 + i);
            noise_priv[i] = (uint8_t)(0x71 + i);
        }
        BitchatIdentity id;
        bitchat_identity_init(&id, seed, noise_priv, "Bj\xC3\xB6rn"); /* Björn */
        assert(strcmp(id.nickname, "Bj\xC3\xB6rn") == 0);

        BitchatPacket ann_pkt;
        assert(bitchat_build_announce(&id, 1766500100000ULL, &ann_pkt));
        uint8_t wire[512];
        size_t wlen = bitchat_packet_encode(&ann_pkt, true, wire, sizeof(wire));
        assert(wlen == 256);
        BitchatPacket ann_dec;
        assert(bitchat_packet_decode(wire, wlen, &ann_dec));
        assert(bitchat_packet_verify(&ann_dec, id.ed_pub));
        BitchatAnnounce ann;
        assert(bitchat_announce_decode(ann_dec.payload, ann_dec.payload_len, &ann));
        assert(strcmp(ann.nickname, "Bj\xC3\xB6rn") == 0);

        const char* utf8_msg = "Hej \xC3\xA5\xC3\xA4\xC3\xB6 \xC3\x85\xC3\x84\xC3\x96!";
        BitchatPacket msg_pkt;
        assert(bitchat_build_message(&id, 1766500100500ULL, utf8_msg, &msg_pkt));
        wlen = bitchat_packet_encode(&msg_pkt, true, wire, sizeof(wire));
        assert(wlen == 256);
        BitchatPacket msg_dec;
        assert(bitchat_packet_decode(wire, wlen, &msg_dec));
        assert(bitchat_packet_verify(&msg_dec, id.ed_pub));
        assert(msg_dec.payload_len == strlen(utf8_msg));
        assert(memcmp(msg_dec.payload, utf8_msg, msg_dec.payload_len) == 0);
    }

    /* 5. External UART keyboard UTF-8 input & whole-codepoint UTF-8 backspace */
    {
        BitchatKbdState kbd;
        bitchat_kbd_init(&kbd);
        char submitted[BITCHAT_KBD_MAX_LEN + 1];

        /* Type "åäö" over UART (6 bytes) */
        const uint8_t seq[] = {0xC3, 0xA5, 0xC3, 0xA4, 0xC3, 0xB6};
        assert(bitchat_kbd_feed_uart(&kbd, seq[0], submitted, sizeof(submitted)) == BitchatKbdEventNone);
        assert(bitchat_kbd_feed_uart(&kbd, seq[1], submitted, sizeof(submitted)) == BitchatKbdEventChanged);
        assert(kbd.len == 2);
        assert(bitchat_kbd_feed_uart(&kbd, seq[2], submitted, sizeof(submitted)) == BitchatKbdEventNone);
        assert(bitchat_kbd_feed_uart(&kbd, seq[3], submitted, sizeof(submitted)) == BitchatKbdEventChanged);
        assert(kbd.len == 4);
        assert(bitchat_kbd_feed_uart(&kbd, seq[4], submitted, sizeof(submitted)) == BitchatKbdEventNone);
        assert(bitchat_kbd_feed_uart(&kbd, seq[5], submitted, sizeof(submitted)) == BitchatKbdEventChanged);
        assert(kbd.len == 6);
        assert(strcmp(kbd.buf, "\xC3\xA5\xC3\xA4\xC3\xB6") == 0);

        /* Single backspace deletes full 2-byte 'ö', leaving "åä" (4 bytes) */
        assert(bitchat_kbd_feed_uart(&kbd, 0x7F, submitted, sizeof(submitted)) == BitchatKbdEventChanged);
        assert(kbd.len == 4);
        assert(strcmp(kbd.buf, "\xC3\xA5\xC3\xA4") == 0);

        /* Append 'Ö' (0xC3 0x96) and submit */
        assert(bitchat_kbd_feed_uart(&kbd, 0xC3, submitted, sizeof(submitted)) == BitchatKbdEventNone);
        assert(bitchat_kbd_feed_uart(&kbd, 0x96, submitted, sizeof(submitted)) == BitchatKbdEventChanged);
        assert(bitchat_kbd_feed_uart(&kbd, '\r', submitted, sizeof(submitted)) == BitchatKbdEventSubmit);
        assert(strcmp(submitted, "\xC3\xA5\xC3\xA4\xC3\x96") == 0);
        assert(kbd.len == 0);
    }

    printf("[PASS] test_utf8_swedish_and_keyboard (UTF-8 decode/decompose/truncate/packets/UART kbd)\n");
}

int main(void) {
    test_ed25519_rfc8032();
    test_bitchat_packets();
    test_dedup_frag_clock();
    test_external_keyboard();
    test_ble_adv_budget_and_uuids();
    test_stream_assembler();
    test_utf8_swedish_and_keyboard();
    printf("ALL HOST TESTS PASSED.\n");
    return 0;
}
