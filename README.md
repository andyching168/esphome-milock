# esphome-milock

ESPHome external component for Xiaomi Smart Door Lock E10 (oms.lock.dl01).

Usage:

```yaml
external_components:
  - source:
      type: git
      url: https://github.com/andyching168/esphome-milock
      ref: main
    components: [milock]

esp32:
  board: esp32-s3-devkitc-1
  framework:
    type: esp-idf

esp32_ble_tracker:

ble_client:
  - mac_address: AA:BB:CC:DD:EE:FF
    id: e10_client
    auto_connect: true

milock:
  ble_client_id: e10_client
  ltmk: "<32-byte key, 64 hex>"
  name: "玄關門"
```
