#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <bt/bt_service/bt.h>
#include <furi_ble/profile_interface.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Stock Flipper Zero firmware 1.5.1 BLE limits:
 * - CFG_BLE_MAX_ATT_MTU = 414 bytes (max ATT payload 411 bytes)
 * - aci_gatt_update_char_value uses uint8_t length over HCI (max 244 bytes per notification)
 * - Characteristic value buffer sized to 512 bytes for incoming writes;
 *   outgoing packets > min(negotiated_mtu - 3, 244) are automatically fragmented via Bitchat FRAGMENT (0x20). */
#define BITCHAT_BLE_CHAR_MAX_LEN   512
#define BITCHAT_BLE_NOTIFY_MAX_LEN 244

typedef void (*BitchatBleRxCallback)(const uint8_t* data, size_t len, void* context);
typedef void (*BitchatBleSubCallback)(bool subscribed, void* context);

typedef struct {
    BitchatBleRxCallback on_rx;
    BitchatBleSubCallback on_subscribe;
    void* context;
} BitchatBleCallbacks;

extern const FuriHalBleProfileTemplate* const bitchat_ble_profile;

/* Send a raw Bitchat wire packet (single notification if <= tx_chunk_max, else FRAGMENT packets) */
bool bitchat_ble_send_packet(
    FuriHalBleProfileBase* profile,
    const uint8_t sender_id[8],
    uint8_t orig_type,
    uint64_t timestamp_ms,
    const uint8_t* wire,
    size_t wire_len);

bool bitchat_ble_is_subscribed(FuriHalBleProfileBase* profile);
uint16_t bitchat_ble_get_mtu(FuriHalBleProfileBase* profile);

#ifdef __cplusplus
}
#endif
