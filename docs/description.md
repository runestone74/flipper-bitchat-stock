# Bitchat on your Flipper, no custom firmware

Want Bitchat on your Flipper without replacing the official firmware?

Custom firmware is a big step just to try a chat app. **Bitchat** runs directly on **official stock Flipper Zero firmware** (built with the official SDK 1.5.1, API 88.2). No custom firmware needed.

Nearby iPhone, Android, or Mac devices running [Bitchat](https://github.com/permissionlesstech/bitchat) discover the Flipper over Bluetooth Low Energy and connect without pairing.

## Three ways to chat

- **Public #mesh chat** with Ed25519 signed announcements and messages.
- **Private 1-to-1 DMs**, end-to-end encrypted with Noise XX and ChaCha20-Poly1305.
- **Quick replies**: scrollable chat history and preset messages loaded from the SD card.

## How it works

1. Copy the .fap file to apps/Bluetooth/ on the SD card and turn Bluetooth on.
2. Open Apps, Bluetooth, Bitchat on the Flipper.
3. Open Bitchat on a nearby phone or Mac and start chatting.

Write with the built-in on-screen keyboard, or plug in an I2C CardKB or a GPIO UART keyboard. Swedish and other Nordic letters are rendered in chat and nicknames. Incoming messages can alert you with sound, vibration and LED, with selectable modes.

**One more thing:** when you exit, the app sends a leave notice and restores the default Bluetooth profile, so the Flipper mobile app reconnects normally.

## Requirements

- A nearby phone or computer running Bitchat that connects to the Flipper as the Bluetooth central.
- Bluetooth enabled on the Flipper Zero.

## Limitations

- Peripheral-only: the Flipper cannot scan for or connect to other devices, and does not relay messages.

## Credits

Thanks to Jack Dorsey and Permissionless Tech for the original Bitchat concept and BLE mesh protocol.

Source code and full documentation: [flipper-bitchat-stock on GitHub](https://github.com/runestone74/flipper-bitchat-stock)
