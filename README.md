# esphome-milock

ESPHome external component for the **Xiaomi Smart Door Lock E10** (`oms.lock.dl01`),
unlocking it over BLE with **no Mi Home app, no cloud, no gateway** — the ESP32 speaks
the lock's proprietary encrypted protocol directly.

To my knowledge this is the first open-source ESPHome integration for the E10: the full
wire protocol was reverse-engineered from the Mi Home Android app (Frida hooks + smali)
and verified frame-by-frame before being implemented. See
[PROTOCOL.md](PROTOCOL.md) for the complete spec.

## Highlights

- 🔓 **One press = unlock.** Each button press runs a complete BLE handshake
  (ECDH + HKDF-SHA256 + AES-CCM encrypted frames) and sends the unlock command.
  Measured: frame sent → lock open acknowledged in **74–150 ms**.
- 🔄 **No cached session needed.** The lock's session expires quickly, so the component
  performs a fresh full handshake on every connection — always works, no stale-key state.
- 🔘 **Button, not lock.** The lock reports no bolt state, so the component exposes a
  button entity; combine it with an HA template lock for a nice UX (recipe below).
- 📦 **Single component, zero external deps.** Pure ESP-IDF + Mbed TLS, works on
  ESP-IDF 5.x/6.x (Mbed TLS 3.x/4.x).

## How it works (60-second version)

1. Scan/connect to the lock over BLE (advertises as `DL01`, random-static MAC).
2. Write the BLE preamble registers (chr `0x0015`/`0x0018`/`0x0027`, write-no-response).
3. App and lock each contribute an ephemeral **ECDH P-256 (secp256r1)** key pair;
   public keys are exchanged as 64-byte raw X‖Y (no 0x04 prefix), ECDH yields the
   32-byte shared secret. IKM = `secret ‖ ltmk` → HKDF-SHA256 → 64-byte session key material.
4. The unlock payload is a single `0x00` byte, AES-128-CCM encrypted and wrapped in a
   DataPacket (`<seq LE16> <ciphertext+tag>`), then written to the miot service
   (`00001000-…-65-6c62-2e74-6f696d2e696d` characteristics), chunked or single-frame
   depending on MTU — both variants supported.
   (`0x2d` seen in the Mi Home app is its internal `securityChipOperate` command id,
   not a wire-level field.)

Full details: [PROTOCOL.md](PROTOCOL.md) (key derivation, channel framing, smali
references, ESPHome implementation pitfalls).

## Requirements

- ESP32 with BLE + ESP-IDF framework (tested on ESP32-S3-DevKitC-1)
- The lock's **ltmk**: a 32-byte key provisioned by the Mi Home cloud. Grab it once from
  the app's storage (MMKV `lock` keys, hex, 64 chars) — see PROTOCOL.md §1.

## Installation

```yaml
external_components:
  - source:
      type: git
      url: https://github.com/andyching168/esphome-milock
      ref: main          # or pin a commit SHA
    components: [milock]

esp32:
  board: esp32-s3-devkitc-1
  framework:
    type: esp-idf

esp32_ble_tracker:

ble_client:
  - mac_address: AA:BB:CC:DD:EE:FF   # your lock (random static; find via esp32_ble_tracker or nRF Connect)
    id: e10_client
    auto_connect: true

milock:
  ble_client_id: e10_client
  ltmk: "<32-byte key as 64 hex chars>"
  name: "Front Door"
```

The `status_sensor` (optional) reports `disconnected` / `ready` / `unlock sent` /
`unlocked` / `unlock failed`.

## Home Assistant: template lock recipe

The physical lock auto-relocks after ~5 s, and there is no bolt sensor, so model the
lock as "unlocked while a 5 s timer is active":

```yaml
# helper: timer "front door unlock timer", duration 5 s → timer.front_door_unlock_timer
- lock:
    - name: "Front Door"
      unique_id: front_door
      state: >
        {{ 'unlocked' if is_state('timer.front_door_unlock_timer', 'active') else 'locked' }}
      unlock:
        - action: timer.start
          target:
            entity_id: timer.front_door_unlock_timer
        - action: button.press
          target:
            entity_id: button.esphome_node_front_door
```

## Limitations & notes

- One-to-one BLE connection: while the ESP32 is connected, the phone (and vice versa)
  gets disconnected.
- `ltmk` is cloud-provisioned and may rotate; if the lock is re-paired/key-rotated,
  re-extract it from the app.
- Unlock-only: the lock accepts no state readback, so there is no "lock" action —
  the lock re-locks itself.

## Repository layout

```
components/milock/   ESPHome component (Python config flow + C++/ESP-IDF)
PROTOCOL.md          Full reverse-engineered protocol spec (繁中)
```

## License

MIT — see [LICENSE](LICENSE).