#include <esp_idf_version.h>
#include <esp_random.h>
#include <esp_system.h> /* esp_reset_reason()：boot 时判别重启/崩溃/上电 */

// IDF 6 的 Mbed TLS 4.x（TF-PSA-Crypto）把 CCM 移進 private 標頭、結構成員
// 以 MBEDTLS_PRIVATE() 包裹；函式簽名與 3.x 完全相同（tag 為獨立緩衝）。
// MBEDTLS_ALLOW_PRIVATE_ACCESS 讓成員以原名存取。
// 注意：這些 include 必须在 milock.h（→ esphome.h）之前。esphome.h 會拉進
// bluetooth_proxy/NimBLE 等標頭，其中 private/ecdsa.h 會先 include
// private/ecp.h——若那时尚未定義 ALLOW_PRIVATE_ACCESS / 走 port wrapper 的
// DECLARE_PRIVATE_IDENTIFIERS，include guard 會把函式宣告與公開成員名锁死
// （bluetooth_proxy active 時才会踩到）。先.include 可保證巨集已生效。
#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(6, 0, 0)
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#include <mbedtls/private/ccm.h>
#include <mbedtls/private/sha256.h>
#else
#include <mbedtls/ccm.h>
#include <mbedtls/sha256.h>
#endif
#include <mbedtls/ecp.h>

#include "milock.h"

#include "esphome/core/helpers.h"
#include "esphome/core/log.h"

#include <string.h>

namespace esphome::milock {

static const char *const TAG = "milock";

/* ============================================================
 * Crypto（移植自 main/milock.c，mbedTLS API 相同）
 * ============================================================ */

static int milock_rng(void *p, unsigned char *out, size_t len) {
  (void) p;
  esp_fill_random(out, len);
  return 0;
}

/* zlib CRC-32（poly 0xEDB88320），执行期建表 */
static uint32_t crc32_table[256];
static bool crc32_ready = false;

static void crc32_init() {
  if (crc32_ready)
    return;
  for (uint32_t i = 0; i < 256; i++) {
    uint32_t c = i;
    for (int k = 0; k < 8; k++)
      c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
    crc32_table[i] = c;
  }
  crc32_ready = true;
}

static uint32_t crc32_zlib(const uint8_t *data, size_t len) {
  crc32_init();
  uint32_t c = 0xFFFFFFFFu;
  for (size_t i = 0; i < len; i++)
    c = crc32_table[(c ^ data[i]) & 0xFF] ^ (c >> 8);
  return c ^ 0xFFFFFFFFu;
}

/* SHA256 直接介面（mbedtls_md_setup(ctx,md,1) 在 Mbed TLS 4.x 會直接回
   BAD_INPUT_DATA——4.x 已移除 md 層內建 HMAC——故改用純 sha256 API 手工做
   ipad/opad 雙層雜湊，3.x/4.x 通吃） */
static void sha256_hash(const uint8_t *data, size_t len, uint8_t out[32]) {
  mbedtls_sha256_context ctx;
  mbedtls_sha256_init(&ctx);
  mbedtls_sha256_starts(&ctx, 0);
  mbedtls_sha256_update(&ctx, data, len);
  mbedtls_sha256_finish(&ctx, out);
  mbedtls_sha256_free(&ctx);
}

/* HMAC-SHA256 */
static void hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen, uint8_t out[32]) {
  uint8_t kpad[64], ipad[64], opad[64], inner[32];

  if (klen > 64) {
    uint8_t hash[32];
    sha256_hash(key, klen, hash);
    memcpy(kpad, hash, 32);
    memset(kpad + 32, 0, 32);
  } else {
    memset(kpad, 0, sizeof(kpad));
    memcpy(kpad, key, klen);
  }
  for (int i = 0; i < 64; i++) {
    ipad[i] = kpad[i] ^ 0x36;
    opad[i] = kpad[i] ^ 0x5c;
  }

  mbedtls_sha256_context ctx;
  mbedtls_sha256_init(&ctx);
  /* inner = SHA256(ipad || msg) */
  mbedtls_sha256_starts(&ctx, 0);
  mbedtls_sha256_update(&ctx, ipad, 64);
  mbedtls_sha256_update(&ctx, msg, mlen);
  mbedtls_sha256_finish(&ctx, inner);
  /* out = SHA256(opad || inner) */
  mbedtls_sha256_starts(&ctx, 0);
  mbedtls_sha256_update(&ctx, opad, 64);
  mbedtls_sha256_update(&ctx, inner, 32);
  mbedtls_sha256_finish(&ctx, out);
  mbedtls_sha256_free(&ctx);
}

/* HKDF-SHA256（extract + expand） */
static void hkdf_sha256(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt, size_t salt_len,
                        const uint8_t *info, size_t info_len, uint8_t *okm, size_t okm_len) {
  uint8_t prk[32], t[32];
  size_t done = 0;
  uint8_t i = 1;

  hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
  while (done < okm_len) {
    /* T(i) = HMAC(prk, T(i-1) || info || i)，T(0) = 空 */
    uint8_t buf[160];
    size_t n = 0;
    if (done > 0) {
      memcpy(buf, t, 32);
      n = 32;
    }
    memcpy(buf + n, info, info_len);
    n += info_len;
    buf[n++] = i;
    hmac_sha256(prk, 32, buf, n, t);
    size_t take = (okm_len - done < 32) ? (okm_len - done) : 32;
    memcpy(okm + done, t, take);
    done += take;
    i++;
  }
}

/* ECDH P-256：產生密鑰對，公鑰輸出 64B raw X||Y（無 0x04 前綴） */
static int ecdh_generate(uint8_t priv_out[32], uint8_t pub_raw[64]) {
  int rc = 0;
  mbedtls_ecp_keypair key;

  mbedtls_ecp_keypair_init(&key);

  /* milock_rng 不使用 p_rng（直接 esp_fill_random），故傳 NULL 即可，
     免除了對 mbedtls_ctr_drbg 的依賴 */
  rc = mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, &key, milock_rng, NULL);
  if (rc == 0) {
    unsigned char buf[65];
    size_t len = 0;
    rc = mbedtls_ecp_point_write_binary(&key.grp, &key.Q, MBEDTLS_ECP_PF_UNCOMPRESSED, &len, buf, sizeof(buf));
    if (rc == 0 && len == 65) {
      memcpy(pub_raw, buf + 1, 64); /* 去掉 0x04 前綴 */
      rc = mbedtls_mpi_write_binary(&key.d, priv_out, 32);
    } else if (rc == 0) {
      rc = -1;
    }
  }
  mbedtls_ecp_keypair_free(&key);
  return rc;
}

/* ECDH P-256：本端私鑰 + peer 64B raw 公鑰 → 共享祕密（32B X 坐標） */
static int ecdh_shared(const uint8_t priv[32], const uint8_t peer_raw[64], uint8_t shared[32]) {
  int rc = 0;
  mbedtls_ecp_keypair key;
  mbedtls_ecp_point peer_pt, z;
  unsigned char point[65];

  point[0] = 0x04; /* 補未壓縮前綴 */
  memcpy(point + 1, peer_raw, 64);

  mbedtls_ecp_keypair_init(&key);
  mbedtls_ecp_point_init(&peer_pt);
  mbedtls_ecp_point_init(&z);

  rc = mbedtls_ecp_group_load(&key.grp, MBEDTLS_ECP_DP_SECP256R1);
  if (rc == 0)
    rc = mbedtls_mpi_read_binary(&key.d, priv, 32);
  if (rc == 0)
    rc = mbedtls_ecp_point_read_binary(&key.grp, &peer_pt, point, sizeof(point));
  if (rc == 0)
    rc = mbedtls_ecp_mul(&key.grp, &z, &key.d, &peer_pt, milock_rng, NULL);
  if (rc == 0)
    rc = mbedtls_mpi_write_binary(&z.X, shared, 32);

  mbedtls_ecp_point_free(&z);
  mbedtls_ecp_point_free(&peer_pt);
  mbedtls_ecp_keypair_free(&key);
  return rc;
}

/* AES-128-CCM 加密：out = ct || tag(4B) */
static int aes128ccm_enc(const uint8_t key[16], const uint8_t nonce[12], const uint8_t *pt, size_t pt_len,
                         uint8_t *out, size_t *out_len) {
  int rc;
  mbedtls_ccm_context ctx;
  mbedtls_ccm_init(&ctx);
  rc = mbedtls_ccm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 128);
  if (rc == 0)
    rc = mbedtls_ccm_encrypt_and_tag(&ctx, pt_len, nonce, 12, NULL, 0, pt, out, out + pt_len, 4);
  mbedtls_ccm_free(&ctx);
  if (rc == 0)
    *out_len = pt_len + 4;
  return rc;
}

/* AES-128-CCM 解密：in = ct || tag(4B)；回傳 0 = 认证成功 */
static int aes128ccm_dec(const uint8_t key[16], const uint8_t nonce[12], const uint8_t *ct_tag, size_t ct_tag_len,
                         uint8_t *pt, size_t *pt_len) {
  int rc;
  mbedtls_ccm_context ctx;
  size_t ct_len = ct_tag_len - 4;
  mbedtls_ccm_init(&ctx);
  rc = mbedtls_ccm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 128);
  if (rc == 0)
    rc = mbedtls_ccm_auth_decrypt(&ctx, ct_len, nonce, 12, NULL, 0, ct_tag, pt, ct_tag + ct_len, 4);
  mbedtls_ccm_free(&ctx);
  if (rc == 0)
    *pt_len = ct_len;
  return rc;
}

/* ============================================================
 * Channel 幀构造（PROTOCOL.md §4，全部 LITTLE_ENDIAN）
 * ============================================================ */

static int frame_ctr(uint8_t *buf, uint8_t cmd, uint16_t val) {
  buf[0] = 0x00;
  buf[1] = 0x00;
  buf[2] = 0x00;
  buf[3] = cmd;
  buf[4] = val & 0xFF;
  buf[5] = (val >> 8) & 0xFF;
  return 6;
}

static int frame_ack(uint8_t *buf, uint8_t code) {
  buf[0] = 0x00;
  buf[1] = 0x00;
  buf[2] = 0x01;
  buf[3] = code;
  return 4;
}

static int frame_single_ack(uint8_t *buf, uint8_t cmd) {
  buf[0] = 0x00;
  buf[1] = 0x00;
  buf[2] = 0x03;
  buf[3] = cmd;
  return 4;
}

static int frame_datapacket(uint8_t *buf, uint16_t seq, const uint8_t *data, uint16_t len) {
  buf[0] = seq & 0xFF;
  buf[1] = (seq >> 8) & 0xFF;
  memcpy(buf + 2, data, len);
  return 2 + len;
}

/* ============================================================
 * Component 生命周期
 * ============================================================ */

void MiLock::setup() {
  ESP_LOGI(TAG, "setup: boot (reset_reason=%d)", (int) esp_reset_reason());
  this->node_state = espbt::ClientState::IDLE;
  /* 鎖為單向：只有開鎖 ACK、無閂狀態回報 → assumed state */
  this->traits.set_assumed_state(true);
  this->traits.set_supports_open(true);
  this->publish_status("disconnected");
}

void MiLock::dump_config() {
  ESP_LOGCONFIG(TAG, "MiLock (Xiaomi E10):");
  ESP_LOGCONFIG(TAG, "  ltmk: %02x%02x%02x%02x...（%d bytes）", this->ltmk_[0], this->ltmk_[1], this->ltmk_[2],
                this->ltmk_[3], 32);
  ESP_LOGCONFIG(TAG, "  open_duration: %ums", static_cast<unsigned>(this->open_duration_));
}

void MiLock::set_ltmk(const std::string &ltmk_hex) {
  auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9')
      return c - '0';
    if (c >= 'a' && c <= 'f')
      return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
      return c - 'A' + 10;
    return -1;
  };
  if (ltmk_hex.size() != 64) {
    ESP_LOGE(TAG, "ltmk must be 64 hex chars");
    return;
  }
  for (int i = 0; i < 32; i++) {
    int hi = nib(ltmk_hex[2 * i]), lo = nib(ltmk_hex[2 * i + 1]);
    if (hi < 0 || lo < 0) {
      ESP_LOGE(TAG, "ltmk: invalid hex char at %d", i);
      return;
    }
    this->ltmk_[i] = (uint8_t) ((hi << 4) | lo);
  }
}

/* ============================================================
 * 寫入辅助
 * ============================================================ */

void MiLock::write_raw(uint16_t handle, esp_gatt_write_type_t write_type, const uint8_t *data, uint8_t len) {
  esp_err_t err = esp_ble_gattc_write_char(this->parent()->get_gattc_if(), this->parent()->get_conn_id(), handle, len,
                                           (uint8_t *) data, write_type, ESP_GATT_AUTH_REQ_NONE);
  if (err != ESP_OK)
    ESP_LOGW(TAG, "write handle=0x%04x err=%d", handle, err);
}

/* 名義上的「立即寫入」實際以 delay=0 入佇列——與 schedule_write 共用同一 FIFO，
 * 確保幀順序（鎖可能在本端分塊公鑰送完前就提前送鎖公鑰，SingleACK/CTR(5,1)
 * 不可插隊到尚未送出的分塊前面）。 */
void MiLock::write_now(uint16_t handle, esp_gatt_write_type_t write_type, const uint8_t *data, uint8_t len) {
  this->schedule_write(handle, write_type, data, len, 0);
}

void MiLock::schedule_write(uint16_t handle, esp_gatt_write_type_t write_type, const uint8_t *data, uint8_t len,
                            uint32_t delay_ms) {
  PendingWrite w{};
  w.due_ms = millis() + delay_ms;
  w.handle = handle;
  w.write_type = write_type;
  w.len = len;
  if (len > w.data.size()) {
    ESP_LOGW(TAG, "schedule_write: len %d truncated", len);
    len = static_cast<uint8_t>(w.data.size() - 1); /* uint8_t 上限 255 */
    w.len = len;
  }
  memcpy(w.data.data(), data, len);
  this->pending_writes_.push_back(w);
}

void MiLock::flush_writes() {
  if (this->pending_writes_.empty())
    return;
  uint32_t now = millis();
  /* 嚴格 FIFO：队首未到時即停，不送後到幀——保證寫入順序（write_now=delay 0
   * 入队尾，若跳过未到期的前项就会插队） */
  for (auto it = this->pending_writes_.begin(); it != this->pending_writes_.end();) {
    if ((int32_t) (now - it->due_ms) >= 0) {
      this->write_raw(it->handle, it->write_type, it->data.data(), it->len);
      it = this->pending_writes_.erase(it);
    } else {
      break;
    }
  }
}

/* ============================================================
 * 狀態機辅助
 * ============================================================ */

void MiLock::set_phase(Phase p, uint32_t timeout_ms) {
  this->phase_ = p;
  this->phase_deadline_ = (timeout_ms > 0) ? millis() + timeout_ms : 0;
}

void MiLock::publish_status(const char *s) {
  if (this->status_sensor_ != nullptr)
    this->status_sensor_->publish_state(s);
}

void MiLock::reset_session() {
  this->ready_ = false;
  this->unlock_ctr_ = 0;
  this->relock_at_ = 0;
  memset(this->lockpub_chunk_len_, 0, sizeof(this->lockpub_chunk_len_));
  memset(this->skm_.data(), 0, this->skm_.size());
  memset(this->enc_data_.data(), 0, this->enc_data_.size());
  this->pending_writes_.clear();
  this->phase_ = PH_IDLE;
  this->phase_deadline_ = 0;
  this->pre_go_at_ = 0;
}

/* discovery + MTU + notify 註冊全部就緒後才起跑 */
void MiLock::maybe_start_handshake() {
  if (this->phase_ != PH_IDLE || this->ready_)
    return;
  if (!this->discovered_ || !this->mtu_ready_ || this->notify_regs_left_ != 0)
    return;
  this->start_handshake();
}

void MiLock::start_handshake() {
  /* 每次連線產生新 ECDH 密鑰對（方案 B） */
  if (ecdh_generate(this->ecdh_priv_.data(), this->ecdh_pub_.data()) != 0) {
    ESP_LOGE(TAG, "ecdh keygen failed");
    return;
  }
  ESP_LOGI(TAG, "handshake start (mtu=%d → %s变体)", this->mtu_, this->nchunks_ == 1 ? "單幀" : "分塊");

  /* 前導序列：chr1c 寫 00 → 02；chr10 寫 a4（pacing 80ms）。
   * 全部用 NO_RSP（Write Command）：GATT discovery 實測 chr10/chr16/chr1c 的
   * Properties=0x14（僅 Write-Without-Response + Notify，無 Write-With-Response 位）。
   * 若用 RSP（Write Request）送進 WNR-only 特徵值，鎖不回 Write Response →
   * Bluedroid 單一 CLCB 被佔住（rsp timer 40s 才放手）→ 後續所有寫入永久排队 →
   * 前導送不進鎖、零 notify（筆電 bt_unlock 實測一律 Write Command）。 */
  const uint8_t w00[] = {0x00};
  const uint8_t w02[] = {0x02};
  const uint8_t wa4[] = {0xa4};
  this->schedule_write(this->h_chr1c_, ESP_GATT_WRITE_TYPE_NO_RSP, w00, 1, 0);
  this->schedule_write(this->h_chr1c_, ESP_GATT_WRITE_TYPE_NO_RSP, w02, 1, 80);
  this->schedule_write(this->h_chr10_, ESP_GATT_WRITE_TYPE_NO_RSP, wa4, 1, 160);
  this->set_phase(PH_PRE_WAIT_MNG, 4000);
  this->publish_status("handshake");
}

/* 前導第三步：chr10 寫 20000000 → 送 CTR(3,nchunks) 声明公鑰塊數 */
void MiLock::pre_go() {
  this->pre_go_at_ = 0;
  const uint8_t go[] = {0x20, 0x00, 0x00, 0x00};
  /* chr10 同為 WNR-only（Properties=0x14）→ 必須 Write Command，理由同 start_handshake */
  this->schedule_write(this->h_chr10_, ESP_GATT_WRITE_TYPE_NO_RSP, go, 4, 0);

  uint8_t f[6];
  int n = frame_ctr(f, 3, (uint16_t) this->nchunks_);
  this->schedule_write(this->h_chr16_, ESP_GATT_WRITE_TYPE_NO_RSP, f, (uint8_t) n, 80);
  ESP_LOGI(TAG, "sent CTR(3,%d) — waiting ACK(1)", this->nchunks_);
  this->set_phase(PH_DECL_KEY, PHASE_TIMEOUT_MS);
}

/* 送本端公鑰（單幀：1 個 DataPacket；分塊：4 塊 18/18/18/10B、30ms pacing） */
void MiLock::send_appkey() {
  if (this->nchunks_ == 1) {
    uint8_t f[2 + 64];
    int n = frame_datapacket(f, 1, this->ecdh_pub_.data(), 64);
    this->schedule_write(this->h_chr16_, ESP_GATT_WRITE_TYPE_NO_RSP, f, (uint8_t) n, 0);
    ESP_LOGI(TAG, "sent app pubkey (single DataPacket)");
    this->set_phase(PH_WAIT_LOCKKEY, PHASE_TIMEOUT_MS);
  } else {
    static const int sz[4] = {18, 18, 18, 10};
    int off = 0;
    for (int i = 0; i < 4; i++) {
      uint8_t f[2 + 20];
      int n = frame_datapacket(f, (uint16_t) (i + 1), this->ecdh_pub_.data() + off, (uint16_t) sz[i]);
      this->schedule_write(this->h_chr16_, ESP_GATT_WRITE_TYPE_NO_RSP, f, (uint8_t) n, (uint32_t) (i * 30));
      off += sz[i];
    }
    ESP_LOGI(TAG, "sent app pubkey (4 chunks)");
    this->set_phase(PH_WAIT_LOCKKEY_CTR, PHASE_TIMEOUT_MS);
  }
}

/* 收到鎖公鑰（64B raw）→ ECDH/HKDF/CRC32/CCM → 送 CTR(5,1) */
void MiLock::derive_keys() {
  uint8_t shared[32], ikm[64];
  int rc = ecdh_shared(this->ecdh_priv_.data(), this->lock_pub_.data(), shared);
  if (rc != 0) {
    ESP_LOGE(TAG, "ecdh rc=%d", rc);
    return;
  }

  memcpy(ikm, shared, 32);
  memcpy(ikm + 32, this->ltmk_.data(), 32);
  hkdf_sha256(ikm, sizeof(ikm), (const uint8_t *) "smartcfg-login-salt", strlen("smartcfg-login-salt"),
              (const uint8_t *) "smartcfg-login-info", strlen("smartcfg-login-info"), this->skm_.data(),
              this->skm_.size());
  ESP_LOGI(TAG, "SKM derived");

  /* encryptData = AES-CCM(CRC32(鎖公鑰 64B raw).LE)，key=SKM[16:32) */
  static const uint8_t ENC_DATA_NONCE[12] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                                             0x18, 0x19, 0x1a, 0x1b};
  uint32_t crc = crc32_zlib(this->lock_pub_.data(), 64);
  uint8_t crc_le[4] = {(uint8_t) (crc & 0xFF), (uint8_t) ((crc >> 8) & 0xFF), (uint8_t) ((crc >> 16) & 0xFF),
                       (uint8_t) ((crc >> 24) & 0xFF)};
  size_t enc_len = 0;
  rc = aes128ccm_enc(this->skm_.data() + 16, ENC_DATA_NONCE, crc_le, 4, this->enc_data_.data(), &enc_len);
  if (rc != 0 || enc_len != 8) {
    ESP_LOGE(TAG, "encryptData rc=%d", rc);
    return;
  }

  uint8_t f[6];
  int n = frame_ctr(f, 5, 1);
  this->schedule_write(this->h_chr16_, ESP_GATT_WRITE_TYPE_NO_RSP, f, (uint8_t) n, 0);
  ESP_LOGI(TAG, "sent CTR(5,1) — waiting ACK(1)");
  this->set_phase(PH_DECL_ENC, PHASE_TIMEOUT_MS);
}

/* 分塊模式：收到一片鎖公鑰 DataPacket；收齊 4 塊 → ACK(0) + 算金鑰 */
void MiLock::lockpub_chunk(uint16_t seq, const uint8_t *data, uint16_t len) {
  if (seq < 1 || seq > 4 || len > 20)
    return;
  int idx = seq - 1;
  memcpy(this->lockpub_chunks_[idx].data(), data, len);
  this->lockpub_chunk_len_[idx] = len;

  int got = 0, total = 0;
  for (int i = 0; i < 4; i++) {
    if (this->lockpub_chunk_len_[i] > 0)
      got++;
    total += this->lockpub_chunk_len_[i];
  }
  if (got == 4) {
    int off = 0;
    for (int i = 0; i < 4; i++) {
      memcpy(this->lock_pub_.data() + off, this->lockpub_chunks_[i].data(), this->lockpub_chunk_len_[i]);
      off += this->lockpub_chunk_len_[i];
    }
    ESP_LOGI(TAG, "lock pubkey assembled (%d B)", total);
    uint8_t f[4];
    int n = frame_ack(f, 0);
    this->schedule_write(this->h_chr16_, ESP_GATT_WRITE_TYPE_NO_RSP, f, (uint8_t) n, 0);
    this->derive_keys();
  }
}

/* ============================================================
 * GATT 事件處理（ESPHome 主迴圈上下文）
 * ============================================================ */

void MiLock::handle_chr16_frame(const uint8_t *d, uint16_t len) {
  if (len < 2)
    return;

  /* MNG：立即 echo（型別 0x04 → 0x05，其餘原樣），前導阶段收到 → 继续 */
  if (len >= 4 && d[0] == 0x00 && d[1] == 0x00 && d[2] == 0x04) {
    /* 256B：兼容 hs16 的 00000401+215×0xf2 大幀（219B） */
    uint8_t echo[256];
    uint16_t n = (len > sizeof(echo)) ? sizeof(echo) : len;
    memcpy(echo, d, n);
    echo[2] = 0x05;
    this->write_now(this->h_chr16_, ESP_GATT_WRITE_TYPE_NO_RSP, echo, (uint8_t) n);
    ESP_LOGI(TAG, "MNG echo (cmd=%d len=%d)", d[3], len);
    if (this->phase_ == PH_PRE_WAIT_MNG)
      this->pre_go_at_ = millis() + POST_MNG_SETTLE_MS; /* 筆電實測：等大 MNG 到達並被 echo 再 pre_go */
    return;
  }

  /* DataPacket：前 2B 為 LE16 seq（非 0000 开头） */
  if (!(d[0] == 0x00 && d[1] == 0x00)) {
    uint16_t seq = d[0] | (d[1] << 8);
    ESP_LOGI(TAG, "DataPacket seq=%d len=%d", seq, len - 2);
    /* 鎖公鑰可能以分塊 DATA 送達（與本端声明无关）——两种 phase 都收；
     * 边缘：单帧 64B DATA（非 SINGLE）視為完整公鑰 */
    bool in_key_phase = (this->phase_ == PH_WAIT_LOCKKEY || this->phase_ == PH_WAIT_LOCKKEY_CTR);
    if (in_key_phase && len >= 2 + 64) {
      memcpy(this->lock_pub_.data(), d + 2, 64);
      ESP_LOGI(TAG, "lock pubkey (single DATA frame) received");
      uint8_t f[4];
      int n = frame_ack(f, 0);
      this->write_now(this->h_chr16_, ESP_GATT_WRITE_TYPE_NO_RSP, f, (uint8_t) n);
      this->derive_keys();
    } else if (in_key_phase) {
      this->lockpub_chunk(seq, d + 2, len - 2);
    }
    return;
  }
  if (len < 4)
    return;

  switch (d[2]) {
    case 0x00: { /* CTR：cmd=byte3, val=LE16 byte4-5 */
      uint8_t cmd = d[3];
      uint16_t val = (len >= 6) ? (d[4] | (d[5] << 8)) : 0;
      ESP_LOGI(TAG, "CTR cmd=%d val=%d", cmd, val);
      if (cmd == 3 && this->phase_ == PH_WAIT_LOCKKEY_CTR) {
        uint8_t f[4];
        int n = frame_ack(f, 1);
        this->write_now(this->h_chr16_, ESP_GATT_WRITE_TYPE_NO_RSP, f, (uint8_t) n);
        ESP_LOGI(TAG, "sent ACK(1) for lock CTR(3,%d)", val);
        this->set_phase(PH_WAIT_LOCKKEY, PHASE_TIMEOUT_MS);
      }
      break;
    }
    case 0x01: { /* ACK：code=byte3；code=5 后接流控 shorts */
      uint8_t code = d[3];
      ESP_LOGI(TAG, "ACK code=%d", code);
      if (this->phase_ == PH_DECL_KEY) {
        /* 實測鎖對 CTR(3,1) 回 ACK(1)、對 CTR(3,4) 回 ACK(4)——code 不固定，
         * 收到任何 ACK 即送本端公鑰（bt_unlock4/5 實測） */
        this->send_appkey();
      } else if (this->phase_ == PH_DECL_ENC) {
        /* 收到 ACK(1) 立即送 encryptData（勿等 ACK(0)——bt_unlock3 教訓：
         * 死等 ACK(0) 會被鎖 ACK(5,[1])×3→ACK(3) 逾時）；
         * ACK(5,[1]) 為鎖催促送資料幀 seq=1，亦視為觸發 */
        bool go = (code == 1);
        if (!go && code == 5 && len >= 6 && (d[4] | (d[5] << 8)) == 1)
          go = true;
        if (go) {
          uint8_t f[2 + 8];
          int n = frame_datapacket(f, 1, this->enc_data_.data(), 8);
          this->write_now(this->h_chr16_, ESP_GATT_WRITE_TYPE_NO_RSP, f, (uint8_t) n);
          ESP_LOGI(TAG, "sent encryptData DataPacket");
          this->set_phase(PH_WAIT_AUTH, PHASE_TIMEOUT_MS);
        }
      }
      break;
    }
    case 0x02: { /* SinglePacket：cmd=byte3, data=byte4+ */
      uint8_t cmd = d[3];
      ESP_LOGI(TAG, "Single cmd=%d datalen=%d", cmd, len - 4);
      /* 實測鎖即使本端声明 chunked 仍以 SINGLE 送公鑰（MTU 大時），且可能在
       * 本端公鑰送完前就送達——PH_DECL_KEY 收到的話先補送本端公鑰（FIFO 保序） */
      bool key_phase = (this->phase_ == PH_WAIT_LOCKKEY || this->phase_ == PH_WAIT_LOCKKEY_CTR ||
                        this->phase_ == PH_DECL_KEY);
      if (cmd == 3 && len >= 4 + 64 && key_phase) {
        if (this->phase_ == PH_DECL_KEY)
          this->send_appkey();
        memcpy(this->lock_pub_.data(), d + 4, 64);
        ESP_LOGI(TAG, "lock pubkey (single frame) received");
        uint8_t f[4];
        int n = frame_single_ack(f, 0);
        this->write_now(this->h_chr16_, ESP_GATT_WRITE_TYPE_NO_RSP, f, (uint8_t) n);
        this->derive_keys();
      }
      break;
    }
    default:
      ESP_LOGI(TAG, "chr16 type=%02x len=%d (ignored)", d[2], len);
      break;
  }
}

void MiLock::handle_chr10_notify(const uint8_t *d, uint16_t len) {
  if (!this->ready_ && len >= 4 && d[0] == 0x21 && d[1] == 0x00 && d[2] == 0x00 && d[3] == 0x00) {
    ESP_LOGI(TAG, "auth OK (21000000) → READY");
    this->ready_ = true;
    this->set_phase(PH_READY, 0);
    this->publish_state(lock::LOCK_STATE_LOCKED);
    this->publish_status("ready");
  } else {
    ESP_LOGI(TAG, "chr10 notify (%d bytes)", len);
  }
}

/* 解鎖回應解密（chr1002 notify：devCtr LE16 + ct||tag） */
void MiLock::handle_unlock_resp(const uint8_t *d, uint16_t len) {
  if (len < 7)
    return;
  uint16_t dev_ctr = d[0] | (d[1] << 8);

  uint8_t nonce[12];
  memcpy(nonce, this->skm_.data() + 32, 4); /* dec nonce base */
  memset(nonce + 4, 0, 8); /* 4B 零填充 + ctr_LE32 的高 2B（ctr<65536 時為 0） */
  nonce[8] = dev_ctr & 0xFF;
  nonce[9] = (dev_ctr >> 8) & 0xFF;

  uint8_t pt[32];
  size_t pt_len = 0;
  int rc = aes128ccm_dec(this->skm_.data(), nonce, d + 2, len - 2, pt, &pt_len);
  if (rc != 0) {
    ESP_LOGW(TAG, "unlock resp CCM auth fail rc=%d (dev_ctr=%d)", rc, dev_ctr);
    this->publish_status("unlock failed");
    return;
  }
  if (pt_len >= 1 && pt[0] == 0x00) {
    ESP_LOGI(TAG, ">>> UNLOCK OK (dev_ctr=%d) <<<", dev_ctr);
    this->publish_status("unlocked");
  } else {
    ESP_LOGI(TAG, "lock resp (dev_ctr=%d, pt_len=%d)", dev_ctr, (int) pt_len);
  }
}

void MiLock::gattc_event_handler(esp_gattc_cb_event_t event, esp_gatt_if_t gattc_if,
                                 esp_ble_gattc_cb_param_t *param) {
  (void) gattc_if; /* 一律用 parent()->get_gattc_if() */
  switch (event) {
    case ESP_GATTC_SEARCH_CMPL_EVT: {
      /* 取 handles 並訂閱 notify（base 會自動寫 CCCD） */
      auto *chr = this->parent()->get_characteristic((uint16_t) 0xFE95, (uint16_t) 0x0010);
      if (chr != nullptr)
        this->h_chr10_ = chr->handle;
      chr = this->parent()->get_characteristic((uint16_t) 0xFE95, (uint16_t) 0x0016);
      if (chr != nullptr)
        this->h_chr16_ = chr->handle;
      chr = this->parent()->get_characteristic((uint16_t) 0xFE95, (uint16_t) 0x001c);
      if (chr != nullptr)
        this->h_chr1c_ = chr->handle;
      /* miot 服務是自訂 128-bit base（00001000-0065-6c62-2e74-6f696d2e696d，
       * "elb.toim.im" 反寫），不能用 16-bit 0x1000/0x1001 查詢 */
      chr = this->parent()->get_characteristic(espbt::ESPBTUUID::from_raw("00001000-0065-6c62-2e74-6f696d2e696d"),
                                               espbt::ESPBTUUID::from_raw("00001001-0065-6c62-2e74-6f696d2e696d"));
      if (chr != nullptr)
        this->h_chr1001_ = chr->handle;
      chr = this->parent()->get_characteristic(espbt::ESPBTUUID::from_raw("00001000-0065-6c62-2e74-6f696d2e696d"),
                                               espbt::ESPBTUUID::from_raw("00001002-0065-6c62-2e74-6f696d2e696d"));
      if (chr != nullptr)
        this->h_chr1002_ = chr->handle;

      if (this->h_chr10_ == 0 || this->h_chr16_ == 0 || this->h_chr1c_ == 0 || this->h_chr1001_ == 0 ||
          this->h_chr1002_ == 0) {
        ESP_LOGE(TAG, "GATT discovery incomplete: chr10=%04x chr16=%04x chr1c=%04x chr1001=%04x chr1002=%04x",
                 this->h_chr10_, this->h_chr16_, this->h_chr1c_, this->h_chr1001_, this->h_chr1002_);
      } else {
        ESP_LOGI(TAG, "handles: chr10=%04x chr16=%04x chr1c=%04x chr1001=%04x chr1002=%04x", this->h_chr10_,
                 this->h_chr16_, this->h_chr1c_, this->h_chr1001_, this->h_chr1002_);
      }

      this->notify_regs_left_ = 3;
      this->parent()->register_for_notify(this->h_chr10_);
      this->parent()->register_for_notify(this->h_chr16_);
      this->parent()->register_for_notify(this->h_chr1002_);
      this->discovered_ = true;
      this->search_cmpl_at_ = millis();
      this->maybe_start_handshake();
      break;
    }

    case ESP_GATTC_CFG_MTU_EVT: {
      if (param->cfg_mtu.status != ESP_GATT_OK) {
        ESP_LOGW(TAG, "cfg_mtu failed (status=%d); use 23", param->cfg_mtu.status);
        this->mtu_ = 23;
      } else {
        this->mtu_ = param->cfg_mtu.mtu;
      }
      this->nchunks_ = ((int) this->mtu_ - 3 >= 68) ? 1 : 4;
      this->mtu_ready_ = true;
      ESP_LOGI(TAG, "MTU=%d → %s变体 (nchunks=%d)", this->mtu_, this->nchunks_ == 1 ? "單幀" : "分塊", this->nchunks_);
      this->maybe_start_handshake();
      break;
    }

    case ESP_GATTC_REG_FOR_NOTIFY_EVT: {
      /* 事件不帶 conn_id；只認我們自己發起的註冊。status 觀測：base 會在此事件內
       * 找 CCCD 並寫 0001（notify）——status!=0 代表訂閱失败（零 notify 的候選原因之一） */
      ESP_LOGI(TAG, "reg_for_notify: handle=0x%04x status=%d", param->reg_for_notify.handle,
               (int) param->reg_for_notify.status);
      if (this->discovered_ && this->notify_regs_left_ > 0) {
        this->notify_regs_left_--;
        if (this->notify_regs_left_ == 0) {
          /* 全部 node ESTABLISHED 前 parent 不 release services → 现在可以標記 */
          this->node_state = espbt::ClientState::ESTABLISHED;
          this->maybe_start_handshake();
        }
      }
      break;
    }

    case ESP_GATTC_WRITE_CHAR_EVT: {
      /* 觀測前導寫入是否送達鎖端。NO_RSP（Write Command）送進 L2CAP 即以此事件
       * 立即完成（status=0）；RSP（Write Request）则需等鎖回 Write Response——
       * status!=0 代表鎖拒收/無回應。handle 對應 chr1c/chr10/chr16/chr1001。 */
      ESP_LOGI(TAG, "write_char: handle=0x%04x status=%d", param->write.handle, (int) param->write.status);
      break;
    }

    case ESP_GATTC_WRITE_DESCR_EVT: {
      /* CCCD 訂閱寫入结果（base 在 REG_FOR_NOTIFY 内自动写 0001）。status!=0 →
       * notify 订阅失败 → 锁的帧收不到（零 notify 的另一候選原因）。 */
      ESP_LOGI(TAG, "write_descr (CCCD): handle=0x%04x status=%d", param->write.handle, (int) param->write.status);
      break;
    }

    case ESP_GATTC_NOTIFY_EVT: {
      uint16_t handle = param->notify.handle;
      uint8_t *value = param->notify.value;
      uint16_t len = param->notify.value_len;
      if (handle == this->h_chr16_) {
        this->handle_chr16_frame(value, len);
      } else if (handle == this->h_chr10_) {
        this->handle_chr10_notify(value, len);
      } else if (handle == this->h_chr1002_) {
        this->handle_unlock_resp(value, len);
      }
      break;
    }

    case ESP_GATTC_DISCONNECT_EVT: {
      ESP_LOGI(TAG, "disconnected");
      this->reset_session();
      this->discovered_ = false;
      this->mtu_ready_ = false;
      this->notify_regs_left_ = 0;
      this->search_cmpl_at_ = 0;
      this->node_state = espbt::ClientState::IDLE;
      this->publish_status("disconnected");
      break;
    }

    default:
      break;
  }
}

/* ============================================================
 * Loop：延遲寫入、timeout、安全网、relock
 * ============================================================ */

void MiLock::loop() {
  this->flush_writes();

  /* handshake 起跑安全网：notify 註冊事件遺失時 2s 後強起 */
  if (this->discovered_ && this->mtu_ready_ && this->phase_ == PH_IDLE && !this->ready_ &&
      this->notify_regs_left_ > 0 && (int32_t) (millis() - this->search_cmpl_at_) > 2000) {
    ESP_LOGW(TAG, "notify registration stalled; forcing handshake start");
    this->notify_regs_left_ = 0;
    this->node_state = espbt::ClientState::ESTABLISHED;
    this->maybe_start_handshake();
  }

  /* 首个 MNG → POST_MNG_SETTLE_MS 沉澱 → pre_go（笔电时序：让可选大 MNG 先被 echo）。
   * phase  guard：若 PH_PRE_WAIT_MNG 已因 4s timeout 自行 pre_go（phase 进 PH_DECL_KEY），
   * 此处不再重复触发。 */
  if (this->pre_go_at_ != 0 && (int32_t) (millis() - this->pre_go_at_) >= 0) {
    this->pre_go_at_ = 0;
    if (this->phase_ == PH_PRE_WAIT_MNG)
      this->pre_go();
  }

  /* phase timeout */
  if (this->phase_ != PH_IDLE && this->phase_ != PH_READY && this->phase_deadline_ > 0 &&
      (int32_t) (millis() - this->phase_deadline_) >= 0) {
    if (this->phase_ == PH_PRE_WAIT_MNG) {
      ESP_LOGW(TAG, "no MNG within timeout; continuing anyway");
      this->pre_go();
    } else {
      this->on_timeout();
    }
  }

  /* 解鎖後延時自動回 LOCKED（assumed state） */
  if (this->relock_at_ > 0 && (int32_t) (millis() - this->relock_at_) >= 0) {
    this->relock_at_ = 0;
    this->publish_state(lock::LOCK_STATE_LOCKED);
  }
}

void MiLock::on_timeout() {
  ESP_LOGE(TAG, "timeout in phase %d — disconnecting for a fresh handshake", (int) this->phase_);
  this->reset_session();
  if (this->parent()->connected())
    this->parent()->unconditional_disconnect();
}

/* ============================================================
 * Lock entity
 * ============================================================ */

void MiLock::control(const lock::LockCall &call) {
  if (!call.get_state().has_value())
    return;
  lock::LockState st = *call.get_state();

  if (st == lock::LOCK_STATE_UNLOCKED || st == lock::LOCK_STATE_OPEN) {
    if (this->do_unlock()) {
      this->publish_state(lock::LOCK_STATE_UNLOCKED);
      if (this->open_duration_ > 0)
        this->relock_at_ = millis() + this->open_duration_;
    }
  } else {
    /* LOCK：鎖無實體上鎖命令（門簧自動回鎖）→ 直接視為已上鎖 */
    this->relock_at_ = 0;
    this->publish_state(lock::LOCK_STATE_LOCKED);
  }
}

/* 解鎖：构造加密幀（ctr LE16 + CCM(00)）寫 chr1001（WRR）。回傳 false = 未送出 */
bool MiLock::do_unlock() {
  if (this->h_chr1001_ == 0) {
    ESP_LOGW(TAG, "unlock requested but not connected");
    return false;
  }
  if (!this->ready_)
    ESP_LOGW(TAG, "unlock requested before handshake ready");

  uint8_t nonce[12];
  memcpy(nonce, this->skm_.data() + 36, 4); /* enc nonce base */
  memset(nonce + 4, 0, 8); /* 4B 零填充 + ctr_LE32 的高 2B（ctr<65536 時為 0） */
  nonce[8] = this->unlock_ctr_ & 0xFF; /* ctr LE32 低 2B */
  nonce[9] = (this->unlock_ctr_ >> 8) & 0xFF;

  uint8_t pt = 0x00;
  uint8_t frame[7];
  size_t flen = 0;
  frame[0] = this->unlock_ctr_ & 0xFF;
  frame[1] = (this->unlock_ctr_ >> 8) & 0xFF;
  this->unlock_ctr_++;

  int rc = aes128ccm_enc(this->skm_.data() + 16, nonce, &pt, 1, frame + 2, &flen);
  if (rc != 0) {
    ESP_LOGE(TAG, "unlock CCM enc rc=%d", rc);
    return false;
  }
  flen += 2;

  this->write_now(this->h_chr1001_, ESP_GATT_WRITE_TYPE_RSP, frame, (uint8_t) flen);
  ESP_LOGI(TAG, "unlock frame sent (ctr=%d)", this->unlock_ctr_ - 1);
  return true;
}

}  // namespace esphome::milock