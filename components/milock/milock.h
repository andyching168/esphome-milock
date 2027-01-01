#pragma once

#include "esphome.h"

#include <esp_gattc_api.h>

#include "esphome/components/text_sensor/text_sensor.h"

#include <array>
#include <vector>

namespace esphome::milock {

namespace espbt = esphome::esp32_ble_tracker;

/// 小米智慧門鎖 E10（oms.lock.dl01）BLE 開鎖 — ESPHome custom component。
///
/// 協議依據：PROTOCOL.md。以 ble_client 為傳輸層，LOCK entity 暴露開鎖動作；
/// 每次 BLE 連線重做完整 handshake（方案 B：鎖端 session 會過期）。
///
/// 事件流（全部在 ESPHome 主迴圈上下文，經 ESP32BLE 事件佇列分派）：
///   SEARCH_CMPL   → 取 GATT handles、register_for_notify(chr10/chr16/chr1002)
///   CFG_MTU       → 記錄 MTU、決定公鑰交换变体（單幀/分塊）
///   两旗標齊備    → 前導序列 → channel handshake → READY
///   REG_FOR_NOTIFY→ node_state = ESTABLISHED
///   DISCONNECT    → 重置 session，等 ble_client 重連
class MiLock : public lock::Lock, public ble_client::BLEClientNode, public Component {
 public:
  MiLock() = default;

  void setup() override;
  void loop() override;
  void dump_config() override;

  void set_ltmk(const std::string &ltmk_hex);
  void set_open_duration(uint32_t ms) { this->open_duration_ = ms; }
  void set_status_sensor(text_sensor::TextSensor *s) { this->status_sensor_ = s; }

  void gattc_event_handler(esp_gattc_cb_event_t event, esp_gatt_if_t gattc_if,
                           esp_ble_gattc_cb_param_t *param) override;

 protected:
  /// Lock entity：UNLOCK/OPEN → 送加密解鎖幀；LOCK → 無實體上鎖命令，直接視為已上鎖。
  void control(const lock::LockCall &call) override;

  // ---- handshake 狀態機 ----
  enum Phase : uint8_t {
    PH_IDLE,             // 未連線/等待
    PH_PRE_WAIT_MNG,     // chr10 寫 a4 後等鎖的 MNG 幀
    PH_DECL_KEY,         // 送 CTR(3,n) 後等 ACK(1)
    PH_WAIT_LOCKKEY_CTR, // chunked：等鎖的 CTR(3,4) 声明
    PH_WAIT_LOCKKEY,     // 收鎖公鑰（單幀 SinglePacket / 分塊 DataPacket）
    PH_DECL_ENC,         // 送 CTR(5,1) 後等 ACK(1)
    PH_WAIT_AUTH,        // 送 encryptData 後等 chr10 21000000
    PH_READY,
  };

  void start_handshake();
  void maybe_start_handshake();  // discovery+MTU+notify 註冊齊備後起跑
  void pre_go();             // 前導第三步：chr10 寫 20000000 → CTR(3,nchunks)
  void send_appkey();        // 送本端公鑰（單幀 1 幀 / 分塊 4 幀）
  void lockpub_chunk(uint16_t seq, const uint8_t *data, uint16_t len);
  void derive_keys();        // 收齊鎖公鑰 → ECDH/HKDF/CRC32/CCM → CTR(5,1)
  void handle_chr16_frame(const uint8_t *d, uint16_t len);
  void handle_chr10_notify(const uint8_t *d, uint16_t len);
  void handle_unlock_resp(const uint8_t *d, uint16_t len);
  bool do_unlock(); /* false = 幀未送出（未連線/加密失敗） */
  void reset_session();
  void on_timeout();
  void set_phase(Phase p, uint32_t timeout_ms);
  void publish_status(const char *s);

  // ---- 延遲寫入佇列（前導序列 pacing、分塊公鑰 pacing；全部寫入皆走此 FIFO）----
  struct PendingWrite {
    uint32_t due_ms;
    uint16_t handle;
    esp_gatt_write_type_t write_type;
    std::array<uint8_t, 256> data;  // 256：容納 MNG echo 大幀（實測 246B）
    uint8_t len;
  };
  void schedule_write(uint16_t handle, esp_gatt_write_type_t write_type, const uint8_t *data, uint8_t len,
                      uint32_t delay_ms);
  void write_raw(uint16_t handle, esp_gatt_write_type_t write_type, const uint8_t *data, uint8_t len);
  void write_now(uint16_t handle, esp_gatt_write_type_t write_type, const uint8_t *data, uint8_t len);
  void flush_writes();

  // ---- GATT handles（0 = 未發現）----
  uint16_t h_chr10_ = 0;  // fe95/0x0010 前導控制 + 狀態 notify
  uint16_t h_chr16_ = 0;  // fe95/0x0016 channel 幀主通道（WNR + notify）
  uint16_t h_chr1c_ = 0;  // fe95/0x001c 前導：寫 00、02
  uint16_t h_chr1001_ = 0;  // miot/0x1001 解鎖幀寫入（WRR）
  uint16_t h_chr1002_ = 0;  // miot/0x1002 解鎖回應 notify

  // ---- 連線/session 狀態 ----
  Phase phase_ = PH_IDLE;
  uint32_t phase_deadline_ = 0;  // millis()；0 = 無 timeout
  bool discovered_ = false;      // SEARCH_CMPL 已處理
  bool mtu_ready_ = false;       // CFG_MTU 已收
  uint16_t mtu_ = 23;
  int nchunks_ = 4;  // 公鑰交换变体：1=單幀、4=分塊
  uint8_t notify_regs_left_ = 0;
  bool ready_ = false;
  uint32_t search_cmpl_at_ = 0;  // millis()；SEARCH_CMPL 到達時間（安全网用）
  uint32_t pre_go_at_ = 0;       // millis()；首个 MNG 后延迟 pre_go() 的时刻（0=无）；对齐笔电 POST_MNG_SETTLE

  // ---- session 金鑰（每次連線重算）----
  std::array<uint8_t, 32> ecdh_priv_{};
  std::array<uint8_t, 64> ecdh_pub_{};  // 本端公鑰 raw X||Y
  std::array<uint8_t, 64> lock_pub_{};  // 鎖公鑰 raw X||Y
  std::array<uint8_t, 64> skm_{};       // session key material
  std::array<uint8_t, 8> enc_data_{};   // handshake step6 encryptData
  uint16_t unlock_ctr_ = 0;
  std::array<uint8_t, 20> lockpub_chunks_[4]{};
  uint16_t lockpub_chunk_len_[4]{};

  // ---- 用戶設定 ----
  std::array<uint8_t, 32> ltmk_{};
  uint32_t open_duration_ = 0;         // ms；0 = 解鎖後不自動回 LOCKED
  uint32_t relock_at_ = 0;             // millis()；0 = 無排程
  text_sensor::TextSensor *status_sensor_ = nullptr;

  std::vector<PendingWrite> pending_writes_;

  static constexpr uint32_t PHASE_TIMEOUT_MS = 8000;
  /// 首個 MNG 到達後、送 20000000/CTR 前的沉澱時間（筆電 POST_MNG_SETTLE=0.4s）：
  /// 讓可選大 MNG（f2×215）先到達並被 echo，避免 20000000/CTR 插隊到它前面。
  static constexpr uint32_t POST_MNG_SETTLE_MS = 400;
};

}  // namespace esphome::milock