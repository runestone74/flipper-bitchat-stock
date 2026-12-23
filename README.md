# Bitchat for Flipper Zero (Stock Firmware)

A peripheral-only **Bitchat BLE** client (`.fap`) for the **Flipper Zero** that runs directly on **official stock Flipper Zero firmware** (no custom firmware or ST full BLE radio stack required).

Nearby iPhone, Android, or Mac devices running [bitchat](https://github.com/permissionlesstech/bitchat) act as BLE centrals, automatically discover the Flipper via the Bitchat mainnet 128-bit service UUID, and connect without pairing so you can read and send signed messages in public `#mesh` chat.

## Screenshots

| Waiting for peers | Active #mesh chat |
| --- | --- |
| ![Waiting for a Bitchat peer](screenshots/01_waiting.png) | ![Active chat with two peers](screenshots/02_chat.png) |

| On-screen keyboard | Bitchat menu |
| --- | --- |
| ![On-screen keyboard](screenshots/03_keyboard.png) | ![Bitchat menu](screenshots/04_menu.png) |

## Features

- **Official Stock Firmware Compatible:** Built against the official Flipper Zero release SDK (`1.5.1`) using only exported stock `furi_ble` GATT peripheral APIs (`bt_profile_start`, `bt_profile_restore_default`, `ble_gatt_service_add`, `ble_gatt_characteristic_init`, `ble_gatt_characteristic_update`, `ble_event_dispatcher_register_svc_handler`).
- **Bitchat v1 Wire Protocol:**
  - Advertises the Bitchat mainnet 128-bit Service UUID (`F47B5E2D-4A9E-4C5A-9B3F-8E1D2C3A4B5C`) and exposes the Bitchat characteristic (`A1B2C3D4-E5F6-4A5B-8C9D-0E1F2A3B4C5D`) with Read, Write, Write Without Response, and Notify (no pairing required).
  - Real **Ed25519** signing and verification (RFC 8032) + **X25519** Noise static public key derivation (RFC 7748) and SHA-256 8-byte peer ID.
  - Supports `ANNOUNCE` (TLV nickname + Noise pubkey + Ed25519 pubkey), `MESSAGE` (`#mesh` broadcast), `LEAVE`, deduplication, and `FRAGMENT` (`0x20`) splitting/reassembly for packets larger than the BLE notification chunk size.
  - Automatic clock offset compensation from incoming peer timestamps when the Flipper RTC is unset or drifted.
  - Persistent identity, nickname (default `flipper`), and clock offset saved to `/ext/apps_data/bitchat_stock/config.txt`.
- **External Keyboard Support:**
  - **I2C CardKB (`0x5F`):** Plug-and-play polling on Flipper external I2C (GPIO `C0` SCL / `C1` SDA). Gracefully idles with zero lag when disconnected.
  - **GPIO UART ASCII Keyboard (115200 8N1):** Non-blocking async RX on Flipper USART (GPIO pins `13` TX / `14` RX) for UART keyboards, Chatpad adapters, or USB-serial terminals.
  - Live compose line at the bottom of the screen when typing on an external keyboard; press `Enter` to send directly to `#mesh` without opening the on-screen keyboard.
- **Clean Exit:** Sends `LEAVE`, releases GPIO UART, and restores Flipper's default Bluetooth profile so the Flipper mobile app reconnects normally.

## Installation

1. Copy `bitchat_stock.fap` to your Flipper Zero SD card at:
   ```
   SD Card/apps/Bluetooth/bitchat_stock.fap
   ```
2. Make sure Bluetooth is enabled on your Flipper Zero (*Settings -> Bluetooth -> ON*).
3. Launch **Apps -> Bluetooth -> Bitchat** on the Flipper Zero.
4. Open **Bitchat** on a nearby iPhone, Android phone, or Mac. The top status bar transitions from `ADV` -> `LINK` -> `SUB` once connected and subscribed.

## Controls

### Flipper D-Pad
- **Up / Down:** Scroll `#mesh` chat history.
- **Left / Right:** Cycle quick preset messages (`Hello from Flipper!`, `Copy`, `On my way`, `Where are you?`, `OK`).
- **Short OK:** Open the built-in `TextInput` keyboard (prefilled with the selected preset or current compose buffer) to edit and send to `#mesh`.
- **Long OK:** Open menu (*Peers & Info*, *Change Nickname*, *Send Announce*, *Clear Chat*).
- **Back:** Send `LEAVE`, restore Flipper's default Bluetooth profile, and exit.

### External Keyboards
- **I2C CardKB (`0x5F`):** Wire `VCC` -> Flipper `3V3` (pin 9), `GND` -> `GND` (pin 8/11/18), `SCL` -> `C0` (pin 16), `SDA` -> `C1` (pin 15).
  - Printable ASCII (`0x20..0x7E`) types into the live compose line (`>text_`).
  - `Backspace` (`0x08` / `0x7F`) deletes the last character.
  - `Enter` (`0x0D` / `0x0A`) sends directly to `#mesh`.
  - `Esc` (`0x1B`) clears the compose buffer.
  - `Up` (`0xB5`) / `Down` (`0xB6`) scroll chat; `Left` (`0xB4`) / `Right` (`0xB7`) cycle presets.
- **GPIO UART (115200 8N1):** Wire keyboard/adapter `TX` -> Flipper `RX` (pin 14) and `GND` -> `GND`. Supports printable ASCII, `Backspace`, `Enter`, `Esc` to clear, and VT100/ANSI arrow keys (`ESC [ A/B/C/D`).

## Building & Testing

### Host Unit Tests
```bash
gcc -std=c11 -Wall -Wextra -Werror -O2 -I. -o tests/test_proto \
    tests/test_proto.c bitchat_proto.c bitchat_kbd.c crypto/ed25519_compact.c
./tests/test_proto
```

### Flipper Zero `.fap` Build
```bash
ufbt update --channel=release
ufbt build
```

## Known Limitations

- **Peripheral-only (no central scanning or relaying):** Official stock Flipper Zero firmware runs ST's "light" BLE radio stack, which cannot scan for or initiate connections to other BLE peripherals. A nearby phone or Mac running Bitchat must act as the BLE central.
- **Public `#mesh` chat only:** End-to-end encrypted private messages (Noise XX) and compressed payloads (`isCompressed` flag) are not implemented in this version.
- **Outgoing BLE notification chunk size:** While stock firmware 1.5.1 supports `CFG_BLE_MAX_ATT_MTU = 414` bytes for incoming writes, STM32WB's `aci_gatt_update_char_value` HCI command uses a 1-byte length field (max `244` bytes per notification). Outgoing packets larger than `min(negotiated_mtu - 3, 244)` are automatically split using standard Bitchat `FRAGMENT` (`0x20`) packets.
- **Legacy 31-byte BLE advertising packet:** To fit the 128-bit Bitchat service UUID (18 bytes) and flags (3 bytes) inside the 31-byte legacy ADV payload, the BLE GAP local device name is kept short (`bitchat`); your chosen nickname is broadcast inside signed `ANNOUNCE` packets.

## Credits

Thanks to Jack Dorsey and [Permissionless Tech](https://github.com/permissionlesstech/bitchat) for the original Bitchat concept and BLE mesh protocol.
