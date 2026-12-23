#include "bitchat_kbd.h"

#include <string.h>

void bitchat_kbd_init(BitchatKbdState* st) {
    if(!st) return;
    memset(st, 0, sizeof(*st));
}

void bitchat_kbd_clear(BitchatKbdState* st) {
    if(!st) return;
    st->len = 0;
    st->buf[0] = '\0';
    st->esc_state = BitchatEscIdle;
}

static BitchatKbdEvent handle_common_ascii(
    BitchatKbdState* st,
    uint8_t byte,
    char* out_submit,
    size_t out_submit_cap) {
    if(byte == 0x08 || byte == 0x7F) {
        if(st->len > 0) {
            st->len--;
            st->buf[st->len] = '\0';
            return BitchatKbdEventChanged;
        }
        return BitchatKbdEventNone;
    }

    if(byte == '\r' || byte == '\n') {
        if(st->len == 0) return BitchatKbdEventNone;
        if(out_submit && out_submit_cap > 0) {
            size_t copy = (st->len < out_submit_cap - 1) ? st->len : (out_submit_cap - 1);
            memcpy(out_submit, st->buf, copy);
            out_submit[copy] = '\0';
        }
        st->len = 0;
        st->buf[0] = '\0';
        return BitchatKbdEventSubmit;
    }

    if(byte >= 0x20 && byte <= 0x7E) {
        if(st->len < BITCHAT_KBD_MAX_LEN) {
            st->buf[st->len++] = (char)byte;
            st->buf[st->len] = '\0';
            return BitchatKbdEventChanged;
        }
        return BitchatKbdEventNone;
    }

    return BitchatKbdEventNone;
}

BitchatKbdEvent bitchat_kbd_feed_cardkb(
    BitchatKbdState* st,
    uint8_t byte,
    char* out_submit,
    size_t out_submit_cap) {
    if(!st || byte == 0x00) return BitchatKbdEventNone;

    if(byte == 0x1B) {
        bool had = (st->len > 0);
        bitchat_kbd_clear(st);
        return had ? BitchatKbdEventCleared : BitchatKbdEventNone;
    }
    if(byte == BITCHAT_CARDKB_KEY_UP) return BitchatKbdEventScrollUp;
    if(byte == BITCHAT_CARDKB_KEY_DOWN) return BitchatKbdEventScrollDown;
    if(byte == BITCHAT_CARDKB_KEY_LEFT) return BitchatKbdEventPresetPrev;
    if(byte == BITCHAT_CARDKB_KEY_RIGHT) return BitchatKbdEventPresetNext;

    return handle_common_ascii(st, byte, out_submit, out_submit_cap);
}

BitchatKbdEvent bitchat_kbd_feed_uart(
    BitchatKbdState* st,
    uint8_t byte,
    char* out_submit,
    size_t out_submit_cap) {
    if(!st) return BitchatKbdEventNone;

    if(st->esc_state == BitchatEscSeen) {
        if(byte == '[') {
            st->esc_state = BitchatEscBracket;
            return BitchatKbdEventNone;
        }
        /* Standalone ESC followed by another key: clear first, then process byte if not ESC */
        st->esc_state = BitchatEscIdle;
        bool had = (st->len > 0);
        bitchat_kbd_clear(st);
        if(byte == 0x1B) {
            return had ? BitchatKbdEventCleared : BitchatKbdEventNone;
        }
        return handle_common_ascii(st, byte, out_submit, out_submit_cap);
    }

    if(st->esc_state == BitchatEscBracket) {
        st->esc_state = BitchatEscIdle;
        if(byte == 'A') return BitchatKbdEventScrollUp;
        if(byte == 'B') return BitchatKbdEventScrollDown;
        if(byte == 'D') return BitchatKbdEventPresetPrev;
        if(byte == 'C') return BitchatKbdEventPresetNext;
        return BitchatKbdEventNone;
    }

    if(byte == 0x1B) {
        st->esc_state = BitchatEscSeen;
        return BitchatKbdEventNone;
    }

    return handle_common_ascii(st, byte, out_submit, out_submit_cap);
}

BitchatKbdEvent bitchat_kbd_uart_esc_timeout(BitchatKbdState* st) {
    if(!st) return BitchatKbdEventNone;
    if(st->esc_state == BitchatEscSeen) {
        st->esc_state = BitchatEscIdle;
        bool had = (st->len > 0);
        bitchat_kbd_clear(st);
        return had ? BitchatKbdEventCleared : BitchatKbdEventNone;
    }
    return BitchatKbdEventNone;
}
