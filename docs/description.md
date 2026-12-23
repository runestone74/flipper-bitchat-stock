Bitchat is a peripheral-only Bitchat BLE client for the Flipper Zero. It runs on official stock firmware, with no custom firmware required.

Nearby phones or computers running the Bitchat app connect to the Flipper over Bluetooth Low Energy without pairing, so you can read and send signed messages in the public #mesh chat.

## Features

- Official stock firmware support, built with the official Flipper Zero SDK.
- Bitchat v1 wire protocol with Ed25519 signed announcements and messages.
- Public #mesh chat with scrollable history and quick preset messages.
- Built-in on-screen keyboard for composing messages.
- Swedish and other Nordic letters are rendered in chat and nicknames.
- Optional external keyboards: I2C CardKB or a GPIO UART ASCII keyboard.
- Sends a leave notice on exit and restores the default Bluetooth profile so the Flipper mobile app reconnects normally.

## Controls

- Up and Down scroll the chat history.
- Left and Right cycle quick preset messages.
- Short OK opens the on-screen keyboard.
- Long OK opens the menu with peers and info, change nickname, send announce and clear chat.
- Back exits the app.

## Requirements

- A nearby phone or computer running Bitchat that connects to the Flipper as the Bluetooth central.
- Bluetooth must be enabled on the Flipper Zero.

## Limitations

- Peripheral-only: the Flipper cannot scan for or connect to other devices, and does not relay messages.
- Public #mesh chat only; encrypted private messages are not supported.

Source code and full documentation: [flipper-bitchat-stock on GitHub](https://github.com/runestone74/flipper-bitchat-stock)
