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
  - mac_address: <LOCK_MAC>
    id: e10_client
    auto_connect: true

milock:
  ble_client_id: e10_client
  ltmk: "<32-byte key, 64 hex>"
  name: "玄關門"
```

The lock reports no bolt state, so milock exposes a **button** entity: each press runs a
full handshake and sends the encrypted unlock frame (cmd 0x2d). The physical lock
auto-relocks after ~5 s, so on the HA side combine it with a template lock whose state
follows a 5 s timer (see [PROTOCOL.md](PROTOCOL.md) §12):

```yaml
- lock:
    - name: "大門鎖"
      unique_id: front_door
      state: >
        {{ 'unlocked' if is_state('timer.front_door_unlock_timer', 'active') else 'locked' }}
      unlock:
        - action: timer.start
          target:
            entity_id: timer.front_door_unlock_timer
        - action: button.press
          target:
            entity_id: button.<esphome_node>_xuan_guan_men
```

See [PROTOCOL.md](PROTOCOL.md) for the full reverse-engineered protocol
(handshake, HKDF/CCM key derivation, channel framing) and implementation notes.
