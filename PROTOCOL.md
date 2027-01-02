# 小米智慧門鎖 E10（oms.lock.dl01）BLE 開鎖協議 — 定案規格

> 全部參數經 Frida hook（manager 層 + GATT 層）還原，並以 hs31（chunked 变体）/hs16（單幀变体）
> 兩組獨立 session 離線驗證全 PASS（CRC32、CCM、HKDF、ECDH、解鎖/回應幀）。
> 日期：2027-01-01。smali 原始碼逐行確認 + 實測流量雙重印證。

## 1. 裝置資訊
| 項目 | 值 |
|---|---|
| 型號 | 小米智慧門鎖 E10（XMZNMS01OD），`oms.lock.dl01`，productId 10249 |
| MAC | `AA:BB:CC:DD:EE:FF`（請替換為你的鎖 MAC） |
| DID | `<YOUR_DID>` |
| token | `<YOUR_24_HEX_TOKEN>` |
| spec | `urn:miot-spec-v2:device:lock:0000A038:oms-dl01:1` |
| ltmk（明文密鑰，32B） | `<YOUR_64_HEX_LTMK>` |
| 限制 | 藍牙 5.3、**一對一連線**（ESP32 連線時手機會被踢掉，反之亦然） |

> ltmk 注意：App 端 MMKV 可能同時存在舊值與新值，handshake 實際使用的是
> `[CONNECTOR_NEW]` 與 HKDF ikm 尾段對應的有效 32B `ltmk`。
> ltmk 屬雲端下發、可能輪換；ESP32 硬編碼此值，若鎖換 Key 需重抄。

## 2. 連線路徑（定案）
```
XmBluetoothManager.connect(mac, cb)
  → onConnectResponse code=0        ← 只代表 BLE 連線建立，GATT 尚未就緒！
  → 輪詢 getConnectStatus(mac) == 2  ← 真正的「GATT 就绪」訊號
  → CoreApiStub.securityChipConnect(mac, null, Proxy)   ← 觸發 handshake
```
ESP32 對應：BLE 連線 + 服務發現完成後即可開始前導序列（不需要等 App 層 status）。

## 3. GATT 結構
### 服務 `fe95`（handshake / channel 層）
| Chr | 性質 | 用途 |
|---|---|---|
| `0x0010` | write (WNR) + notify | 前導控制：寫 `a4`、`20000000`；鎖經此回 `20/21/22/E0/E4/E5 000000` 狀態 |
| `0x0016` | write (WNR) + notify | **channel 幀主通道**：所有 CTR/ACK/Single/MNG/DataPacket 幀 |
| `0x001c` | write (WNR) + notify | 前導：連線後先寫 `00`、再寫 `02` |

> **GATT properties 實測（btmon_unlock5 discovery）**：fe95 三通道 Properties 皆 `0x14`
> = Write-Without-Response + Notify（**無 Write-With-Response 位**）。對 WNR-only 特徵值
> 送 Write Request 時鎖永不回 Write Response → Bluedroid 單一 CLCB 被rsp timer（40s）
> 佔住 → 後續寫入全部排队送不出（零 notify 根因）。**所有 fe95 寫入必須用 Write Command
> （`ESP_GATT_WRITE_TYPE_NO_RSP`）**；唯 `0x1001`（Properties=`0x08`）用 Write Request。

### 服務 `0x1000`（miot 私有，解鎖指令）
| Chr | 性質 | 用途 |
|---|---|---|
| `0x1001` | write（**WRITE_WITH_RESPONSE**） | App → 鎖：加密解鎖幀 |
| `0x1002` | notify | 鎖 → App：解鎖回應/狀態事件（加密幀） |
| `0x1003` | notify | 鎖 → App：事件（實測未用於開鎖链路） |

（另有服務 `0x0100`（chr `0101/0102`）與標準 0x1800/0x1801，與開鎖無關。）

> **btmon_unlock5 實測 value handle**：chr10=0x0015、chr16=0x0018、chr1c=0x0027、
> chr1001=0x0031、chr1002=0x0033（CCCD=0x0016/0x0019/0x0034）。早期記錄的
> 0x0014/0x0017/0x0026/0x0030/0x0032 為 declaration handle（差 1）。
> 韌體端一律以 UUID 查找 handle，不受此差異影響；fe95 三寫入通道皆 write-without-response。

### chr 0x0010 通知前綴常數（明文，不走加密層）
`20000000`（handshake 進行中）、`21000000`（**auth 成功**）、`22000000`、`E0000000`、`E4000000`、`E5000000`。

## 4. Channel 幀型別（smali 序列化碼逐類確認，全部 LITTLE_ENDIAN）
幀前 2B 恒為 `0000`（保留/长度高位），第 3B 為型別：

| 型別 | 名稱（App 內部名） | 序列化 | 範例 |
|---|---|---|---|
| `0x00` | CTR (`qa1`) | `0000 00 <cmd:1> <val:LE16>` | `000000030100` = CTR(cmd=3, val=1) |
| `0x01` | ACK (`oo000o`) | `0000 01 <code:1> <short×N LE16>` | `00000101`=ACK(1)；`00000100`=ACK(0)；`00000105 0100`=ACK(5,[1]) 分塊流控 |
| `0x02` | Single (`gic`) | `0000 02 <cmd:1> <data>` | `00000203`+64B = 鎖公鑰（單幀变体） |
| `0x03` | SingleACK (`ohc`) | `0000 03 <cmd:1>` | `00000300` = SingleACK(0) |
| `0x04` | MNG (`cq7`) | `0000 04 <cmd:1> <data>` | `0000040006f2` |
| `0x05` | MNGAck (`bq7`) | `0000 05 <cmd:1> <data>` | `0000050006f2` |
| （無前綴） | DataPacket (`i63`) | `<seq:LE16> <data>` | `0100`+chunk（分塊傳輸幀） |

收幀解析器（`j07.o0000`）：讀 LE16 header；若為 0 再讀 2B 型別字組，迴圈讀 short 分派。
**MNG 處理規則（實測歸納）**：收到 `0000 04` 幀 → 原樣回 `0000 05`+同 cmd+同 data（泛化 echo）。
hs31 僅見 `0000040006f2`；hs16 另有 `00000401`+215×`f2` 大幀（語義未確認，僅大 MTU/首次連線出現；echo 處理即可）。

## 5. 完整 Handshake 時序（每次連線重做；锁端每次產生新暫時公鑰）

### 5.1 前導序列（两种变体相同）
```
W  chr1c ← 00                (WNR，Write Command)
W  chr1c ← 02                (WNR，Write Command)
W  chr10 ← a4                (WNR，Write Command)
R  chr16 ← 0000040006f2      (MNG)
W  chr16 → 0000050006f2      (MNGAck echo)
[R chr16 ← 00000401+f2×215   (可選大 MNG，大 MTU 变体；收到就 echo 00000501+f2×215)]
W  chr10 ← 20000000          (WNR)
```

### 5.2 公鑰交换 — 两种变体（取決於协商後 ATT MTU）
**判定**：`mtu-3 >= 68` → 單幀变体（nchunks=1）；否則 chunked 变体（nchunks=4）。

> **筆電實測定案（bt_unlock4/5，MTU 247，開鎖成功×2）**：
> 1. **鎖公鑰送達格式由鎖端決定，與本端声明的 CTR(3,N) 无关**——即使声明
>    CTR(3,4)，筆電端兩次實測鎖都直接送 SinglePacket 64B。（手機 hs31 送分塊，
>    疑與鎖端視角 MTU 有关。）收集端須泛化：SINGLE 或累積 DATA 塊至 64B 皆可。
> 2. **鎖對 CTR(3,N) 的 ACK code 不固定**：筆電 CTR(3,1)→`ACK(1)`、CTR(3,4)→`ACK(4)`；
>    手機 hs31 CTR(3,4)→`ACK(1)`。等待條件須放寬為「任何 ACK」。
> 3. **鎖公鑰可能在本端公鑰送完前就送達**（chunked 實測：鎖回 ACK(4) 後立即送
>    SINGLE）——收集與本端送塊須可交錯，不可依赖 phase 順序。

#### 单幀变体（hs16 + bt_unlock4/5 筆電實錄一致）— ESP32 请求大 MTU 後的主要路径
```
W  chr16 → 000000030100              CTR(cmd=3, val=1)  声明公鑰 1 幀
R  chr16 ← 00000101                  ACK(1)
W  chr16 → 0100 + AppPubKey(64B)     DataPacket(seq=1)
R  chr16 ← 00000100                  ACK(0)（公鑰收訖）
R  chr16 ← 00000203 + LockPubKey(64B)  SinglePacket(cmd=3)
W  chr16 → 00000300                  SingleACK(0)
   …本端計算（§6）…
W  chr16 → 000000050100              CTR(cmd=5, val=1)
R  chr16 ← 00000101                  ACK(1)
W  chr16 → 0100 + encryptData(8B)    DataPacket(seq=1)（收到 ACK(1) 立即送，勿等 ACK(0)）
R  chr16 ← 00000100                  ACK(0)（收齊確認，非必須等待項）
R  chr10 ← 21000000                  auth OK → handshake 完成
```

**step6 失敗模式（bt_unlock3 教訓）**：CTR(5,1) 後若遲送 encryptData，鎖會送
`ACK(5,[1])`×~3（每 ~450ms 催促「送第 1 個資料幀」）→ `ACK(3)`（放棄）→
chr10 `22000000`（encryptData 未送達之失敗）。**正解：收到 ACK(1) 立即送。**

#### Chunked 变体（hs31 手機錄 + bt_unlock3 筆電錄比對）
```
W  chr16 → 000000030400              CTR(cmd=3, val=4)  声明公鑰分 4 塊
R  chr16 ← 00000101 或 00000104      ACK(1)（手機）／ACK(4)（筆電）——code 不固定
   （App 公鑰分 4 塊 DataPacket 直寫 GATT，manager 層不可見：18+18+18+10B）
   鎖公鑰送達（筆電實測直接 SINGLE 64B；手機 hs31 為分塊）：
   筆電路徑：R 00000203+64B → W 00000300 SingleACK
   手機路徑：R 000000030400 鎖声明 CTR(3,4) → W 00000101 ACK(1)
             R 0100+18B / 0200+18B / 0300+18B / 0400+10B → W 00000100 ACK(0)
   …本端計算（§6）…
W  chr16 → 000000050100              CTR(cmd=5, val=1)
R  chr16 ← 00000101                  ACK(1)
W  chr16 → 0100 + encryptData(8B)    DataPacket 直寫 GATT（立即送）
R  chr16 ← 00000100                  ACK(0)（hs31 錄得，非必須等待項）
R  chr10 ← 21000000                  auth OK
```

### 5.3 状态機要點（ESP32 實作依據）
1. 事件驱动：任何狀態收到 MNG(`000004`) 一律 echo MNGAck（`000005`+`data[3:]`），直到連線結束。
2. 收到鎖的 CTR(cmd=3,N) 声明 → 回 ACK(1)。
3. 收到 DataPacket → 依 seq 組裝；湊滿 64B 鎖公鑰 → 分塊变体回 ACK(0)、收到 SinglePacket 回 SingleACK(`00000300`)。單幀 64B DATA 幀邊緣情况亦視為完整公鑰。
4. **公鑰交换階段收到任何 ACK（code 1/4/…）即送本端公鑰**；鎖公鑰收集独立於送塊 phase（可能先到）。
5. **step6：收到 ACK(1) 立即送 encryptData**；ACK(5,[1]) 亦視為觸發（催促）；**不可等 ACK(0)**。
6. ACK 語義彙總：`ACK(1)`=ready、`ACK(5,[N])`=催促送第 N 個 DataPacket、`ACK(3)`=放棄/逾時、`ACK(0)`=收齊/完成、`ACK(4)`=對 CTR(3,4) 的回應（語義未明）。
7. 全程 5~8s 無進展 → 放棄重連。
8. `21000000`（chr10）= auth 成功旗幟；`22000000` = encryptData 未送達失敗；收到 21 即進入 READY。

## 6. Crypto 定案（hs31+hs16 離線驗證全 PASS）

### 6.1 金鑰協商
- 雙邊各產生 ephemeral **ECDH P-256（secp256r1）** 密鑰對；**公鑰一律 64B 原始 X‖Y，無 0x04 前綴**。
  （App 端本地加 `0x04` 組未壓縮 EC 點做 ECDH；ESP32 用 mbedTLS `mbedtls_ecdh_read_public` 時同样補 0x04。）
- ECDH → **32B shared secret**（= 共享點 X 坐標，big-endian）。
- **IKM(64B) = shared_secret(32B) ‖ ltmk(32B)**
- **SKM(64B) = HKDF-SHA256(IKM, salt=`smartcfg-login-salt`, info=`smartcfg-login-info`, L=64)**

### 6.2 SKM 佈局（兩個 session 逐 byte 對拍確認）
| 偏移 | 長度 | 用途 |
|---|---|---|
| `[0..16)` | 16B | **解密金鑰**（鎖→App） |
| `[16..32)` | 16B | **加密金鑰**（App→鎖；handshake encryptData 亦用此段） |
| `[32..36)` | 4B | 解密 nonce base |
| `[36..40)` | 4B | 加密 nonce base |
| `[40..64)` | 24B | 未使用 |

### 6.3 handshake encryptData（step6）
```
crc4  = CRC-32 zlib（poly 0xEDB88320、init/final 0xFFFFFFFF）對「原始 64B 鎖公鑰」（不加 0x04），輸出小端序 4B
encryptData(8B) = AES-128-CCM(key = SKM[16..32), nonce = 101112131415161718191a1b（12B 常數）,
                             mac_len = 4, 無 AAD, pt = crc4) = ct ‖ tag(4B)
```

### 6.4 解鎖加密幀（App → 鎖，write `0x1001` WRR）
```
frame = [ctr:LE16(2B)] ‖ AES-128-CCM(key = SKM[16..32),
        nonce = SKM[36..40) ‖ 00000000 ‖ ctr:LE32(4B), mac_len=4, 無 AAD, pt = 00)
輸出 = ct ‖ tag(4B)；每個新 session 的 ctr 從 0 起算、每幀 +1
```

### 6.5 鎖回應解密（notify `0x1002`）
```
frame = [devCtr:LE16(2B)] ‖ ct ‖ tag(4B)
plaintext = AES-128-CCM-Decrypt(key = SKM[0..16),
            nonce = SKM[32..36) ‖ 00000000 ‖ devCtr:LE32(4B), mac_len=4)
```
- `devCtr=1`、pt=`00` → **開鎖成功 ACK**
- `devCtr=2`、pt=`0b00000000000000000000` → 鎖狀態事件

## 7. 驗證向量格式（實測摘要，密鑰與實際封包值已脫敏）
- **chunked 變體（hs31）**：鎖公鑰分 4 塊（18/18/18/10B）送達，組裝為 64B 後計算 `CRC32(鎖公鑰).LE`（4B）→ AES-128-CCM 加密為 8B `encryptData` → 解鎖幀 `0000 <ct+tag(5B)>` → 鎖回 `devCtr=1` 明文 `00`、`devCtr=2` 明文 `0b00000000000000000000`。
- **單幀變體（hs16 / 筆電端 bleak）**：鎖公鑰以單幀 `00000203` + 64B `SinglePacket` 送達，回應 `00000300`（SingleACK）後流程與 chunked 變體完全一致，ECDH P-256 產生 32B shared secret → HKDF-SHA256 衍生 64B SKM → 解鎖幀 `0000 <ct+tag(5B)>` → 鎖回 `devCtr=1` 明文 `00`。

## 8. ESP32-S3 實作（方案 B：每次連線完整 handshake）
- 锁端 session 會過期、每次連線產生新暫時公鑰 → **不持久化 session key**；ESP32 每次連線自產 ECDH 密鑰對、重做 §5 全流程。
- 栈：ESP-IDF **NimBLE central** + **mbedTLS**（ECDH P-256 / HKDF-SHA256 / AES-CCM / 自實作 zlib CRC-32）。
- 連線後請求大 MTU（preferred 247）→ 走單幀变体；同时兼容 chunked 变体（狀態機見 §5.3）。
- 開鎖触发：GPIO 按鈕（預設 GPIO0/BOOT）→ READY 状态下送 §6.4 幀到 `0x1001`（WRR）→ 等 `0x1002` notify 解密 pt=`00`。
- 一对一条連線：ESP32 连线时手機會被踢掉；斷線後自動重掃重連。
- 加密運算量極小（單幀 ≤ 20B），ESP32-S3 綽綽有餘。

## 9. 未解么小問題（不阻塞實作）
- `00000401`+f2×215 大 MNG 幀的確切含義與出現條件（僅大 MTU/首次連線觀察到；泛化 echo 已足夠）。
- CTR cmd=3 的官方語義（現解讀為「公鑰塊數声明」：val=1 單幀、val=4 分 4 塊，兩個变体皆吻合）。
- `ACK(4)` 的語義（筆電端對 CTR(3,4) 之回應）。
- 鎖端選擇 SINGLE/分塊送鎖公鑰的觸發條件（疑與鎖視角 ATT MTU 相关）。

## 10. 關鍵原始碼位置（smali）
| 功能 | 文件 |
|---|---|
| Login handshake 狀態機 | `smali12/.../security/securitychipauth/OooO.smali`（step 分發 L1377、step4/5 L1484–1977、step6 L1977、nonce 常數 L2134） |
| handshake base 類別 | `smali12/.../securitychipauth/OooO00o.smali` |
| 加密封裝 | `smali12/_m_j/au0.smali`（encrypt L1401 / decrypt L333） |
| AES-CCM 核心 / ECDH KeyPair | `smali4/_m_j/qn6.smali`（L1030 / L7729，secp256r1） |
| KDF（HmacSHA256） | `smali12/_m_j/cj5.smali` |
| counter 管理 | `smali12/_m_j/zt0.smali`（getAppNonce L185） |
| session key / ltmk 快取 | `smali12/_m_j/iy0.smali` |
| Operate（UUID/派發） | `smali12/.../securitychipauth/OooOO0.smali` |
| 解鎖回應回調 | `smali12/_m_j/eu0.smali`（writeEncryptOperator L545） |
| GATT 寫入 Manager | `smali13/_m_j/ul0.smali` |
| 封包型別 | `smali13/_m_j/`：`qa1`(CTR)/`oo000o`(ACK)/`gic`(Single)/`ohc`(SingleACK)/`cq7`(MNG)/`bq7`(MNGAck)/`i63`(DataPacket) |
| 封包解析器 | `smali7/_m_j/j07.smali`（`o0000([B)` L8046） |
| channel 收發/分塊 | `smali13/_m_j/rw1.smali`（L68 收幀分派、L340–470 MNG）、`vw1.smali`（performSend L3240+） |
| 去前 4B 工具 | `smali13/_m_j/k81.smali` |

## 11. ESPHome 實作陷阱（ESP-IDF 6 / Mbed TLS 4.x，實測踩雷記錄）

1. **`mbedtls_md_setup(&ctx, md, 1)` 在 4.x 直接回 `BAD_INPUT_DATA`**——md 層已移除
   內建 HMAC（`extras/md.c`：`if (hmac != 0) return MBEDTLS_ERR_MD_BAD_INPUT_DATA;`）。
   未檢查回傳值時 `md_ctx` 保持 NULL → 後續 `mbedtls_md_starts` 寫 `NULL+0x20`
   → StoreProhibited @ 0x40 crash（發生在收到鎖公鑰後的 `derive_keys()`→HMAC）。
   **修法**：改用 `mbedtls/private/sha256.h` 的純 SHA256 API 手工做 ipad/opad
   雙層雜湊（3.x/4.x 通吃）。commit `07163d0`。
2. **GATT 寫入型別**：chr10/16/1c Properties=0x14（僅 WNR+Notify）→ 必須
   `ESP_GATT_WRITE_TYPE_NO_RSP`；用 RSP 寫入時鎖永不回 Write Response，Bluedroid
   40 秒逾時直接斷線（零 notify 的假象）。chr1001=0x08（僅 WRR）→ 保持 RSP。
3. **include 順序**：mbedtls headers 必须在 `milock.h`（→`esphome.h`）之前；
   IDF6 需 `MBEDTLS_ALLOW_PRIVATE_ACCESS` + `private/ccm.h`、`private/sha256.h`。
4. **safe_mode rollback**：新韌體須開機存活 60s 才被標記 valid；crash 在 60s 內
   → bootloader rollback 回舊 partition（NAS OTA「成功」但裝置跑舊碼的根因）。
5. **128-bit 服務 UUID**：chr1001/1002 的 base 為 `00001000-0065-6c62-2e74-6f696d2e696d`，
   不能用 16-bit UUID 查詢，须 `ESPBTUUID::from_raw()` 完整字串。

**實測驗證（2027-01-01 21:26，USB 燒錄 07163d0）**：handshake 全鏈路 →
`auth OK → READY` → lock OPEN → `UNLOCK OK (dev_ctr=1)`，全程 74ms。

## 12. HA 整合架構（Lock → Button 改造）

### 最終架構
```
HA lock.front_door (template lock)
  ├─ unlock 動作 → timer.start(5s) + button.press(ESPHome milock button)
  │                  └→ ESP32-S3 每次連線完整 handshake → DataPacket(seq LE16)+CCM(明文 0x00) 寫 chr1001 → BLE 鎖開
  │                     （0x2d 是米家 App 內部 securityChipOperate 指令編號，非線上欄位）
  └─ state 模板  → timer active ? 'unlocked' : 'locked'（鎖體 5 秒必自動回鎖，HA 狀態跟隨 timer）
```
- 鎖無閂狀態回報 → firmware 端不實作 Lock entity（無狀態可維護/relock），改 expose
  **Button entity**（`press_action()` 送解鎖幀，status_sensor：disconnected/ready/unlock
  sent/unlocked/unlock failed）。
- HA 端建議搭配 `template` lock 與 5 秒 `timer` helper 模擬鎖體自動回鎖（完整 YAML 範例見 `README.md`）。

### 未解小問題（不阻塞）
- f2×215 MNG cmd=1 幀含義；CTR cmd=3 val 官方語義；ACK(4) 語義。
- 筆電端（bleak）鎖一律送 SINGLE 而米家 App 送分塊的原因。