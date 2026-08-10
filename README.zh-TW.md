# Mobile Claude AI

[English](README.md) · **繁體中文**

把你自己的 Claude Code 裝進隨身碟 —— 憑證加密存放、每次啟動都經過你自己的伺服器授權，**遺失時可立即撤銷**。

插進任何一台 Windows 電腦，輸入 PIN，開始工作。拔掉後不留任何痕跡。萬一弄丟，在你的伺服器上一行指令，金庫就永遠打不開了 —— 而且**完全不影響你其他任何裝置**。

> **這是給你自己的憑證、在你自己的電腦上使用的個人工具。**
> 它不是用來讓別人共用你的 Claude 訂閱，也不是託管服務。請見 [使用範圍與限制](#使用範圍與限制)。

---

## 為什麼要做這個

Claude Code 的憑證是**明文**存在每台電腦的家目錄裡。你在電腦之間移動就得重新登入，而萬一某台電腦遺失，**沒有辦法只撤銷那一台**。

這個專案把憑證改放在隨身碟上、用三個因素加密，並且把「一鍵停用」的開關放在你自己的伺服器上。

## 三因素金庫

`金庫金鑰 = PBKDF2(USB序號 | 伺服器金鑰 | PIN)` —— 三者缺一不可：

| 因素 | 來源 | 防止什麼 |
|---|---|---|
| 你**擁有**的 | USB 硬體序號 | 把檔案複製到另一支隨身碟 |
| **遠端**授權 | 伺服器發的 `server_key` | 隨身碟遺失 —— 在伺服器端撤銷即可 |
| 你**知道**的 | PIN（伺服器端驗證） | 撿到實體隨身碟的人 |

PIN **從不離開隨身碟**：送出的只是 PBKDF2 驗證子，伺服器比對不符就不發 `server_key`。因此被偷走的隨身碟**沒有離線破解的著力點** —— 拿不到 `server_key`，就沒有東西可以拿來暴力破解金庫。輸錯 PIN 會遞增鎖定（5 次 → 15 分 → 1 小時 → 6 小時 → 24 小時）。

**隨身碟上不存放任何長期祕密。** 認證靠 `序號 + PIN`；解鎖成功後才核發一個 12 小時的短期 session token 給其他功能使用。

## 功能

- **可攜** —— 自帶 Node 與 Claude Code CLI，主機不用安裝任何東西，磁碟代號變了也能用。
- **原生 CLI** —— 執行真正的 `claude` 程式，完整的互動介面與對話連續性，不是包一層殼。
- **稽核** —— 每次啟動（時間、IP、電腦名稱、使用者、作業系統）與每一句指令都記錄到你的伺服器；離線時先存在本機，之後自動補送。
- **工作階段稽核** —— 結束時上傳一份精簡記錄：實際執行了哪些工具、指令、檔案。
- **可攜記憶** —— 一個可搜尋的經驗庫，助理會讀也會寫，並在每次開始時自動載入，讓 know-how 跟著你在不同電腦之間移動。記錯的內容可以修正或封存。
- **Ops 模式** —— 可選擇性地遞送「只在這次工作階段存在」的祕密（SSH 金鑰、token），金庫上鎖時一併銷毀。
- **遠端指令** —— 可排入 `force_lock`（強制上鎖）、`rotate_pin`（要求改 PIN）或一則訊息，隨身碟下次連線時執行。
- **簽章自我更新** —— 伺服器發布 Ed25519 簽章的檔案清單；隨身碟以內建公鑰驗證，**驗不過就拒絕更新**。
- **工作日誌** —— 可透過伺服器把記錄寫進你自己的工作日誌 API，其 token 完全不會出現在隨身碟上。

## 目錄結構

```
disk/                        # 隨身碟的內容
  Mobile Claude.bat               # 啟動器
  Mobile Claude (ops).bat         # 啟動器 + 遞送工作階段祕密
  Change PIN.bat             # 變更 PIN
  Update.bat                 # 更新
  .mca/                      # 隱藏資料夾；所有機件都在這裡
    claude-cli/              # （你自行放入）Node 與 @anthropic-ai/claude-code
    claude-home/             # 被導向的 HOME；憑證只在執行期間存在於此
    vault/
      vault.js               # 三因素加解密、PIN 輸入、變更 PIN
      get-serial.ps1         # 讀取 USB 硬體序號
      setup-hook.js          # 依當下磁碟代號註冊 hooks
      log-prompt.js          # UserPromptSubmit -> 寫入本機佇列
      flush-log.js           # 送出佇列（可離線）
      digest.js              # SessionStart -> 注入回憶起的經驗
      session-end.js         # Stop -> 上傳工作階段稽核
      exp.js                 # 經驗庫客戶端（add/list/get/edit/del）
      worklog.js             # 工作日誌客戶端
      update.js              # 簽章自我更新
      config.json.example
    workspace/
      CLAUDE.md              # 告訴這個可攜助理它自己是什麼
      MEMORY.md

server/
  api.php                    # verify / set-pin / cmd-log / exp-* / worklog-add /
                             # session-log / manifest / file
  auth.py                    # 管理指令：register / revoke / enable / status / log
  schema.sql                 # 資料庫結構
  config.example.php
```

## 安裝設定

### 1. 伺服器

需求：PHP 8（含 mysqli、openssl；若要簽章更新則需 libsodium）、MySQL/MariaDB、Python 3 加 `pymysql`（管理指令用）、以及 HTTPS。

```bash
mysql -u root -p < server/schema.sql            # 建立 mobile_claude_ai 資料庫
# 授予一個最小權限帳號 SELECT/INSERT/UPDATE，然後：
cp server/config.example.php /網站根目錄之外/config.php   # 填入設定
# 用 HTTPS 提供 server/api.php；它預設引用 ../includes/config.php —
# 請依你放置 config.php 的位置調整那行 require。
```

### 2. 註冊隨身碟

在插著隨身碟的電腦上讀出硬體序號：

```
node disk/.mca/vault/vault.js --action=serial --drive=D
```

然後在伺服器上：

```bash
export MCA_DB_PASS=...        # 參見 auth.py 的 DB_CONFIG
python3 server/auth.py register 'HW:XXXXXXXXXXXX' '我的隨身碟' '王小明'
```

每支碟都可以記錄名稱、持有人、聯絡方式與備註 —— 當你發出多支碟時特別有用：

```bash
python3 server/auth.py set-info 'HW:XXXX' owner   '王小明'
python3 server/auth.py set-info 'HW:XXXX' contact 'ming@example.com'
python3 server/auth.py set-info 'HW:XXXX' name    '外勤筆電專用碟'
python3 server/auth.py set-info 'HW:XXXX' note    '2026-08 發出'
python3 server/auth.py set-info 'HW:XXXX' group   'team-a'   # 共用記憶池
```

### 3. 準備隨身碟

1. 把 `disk/` 的內容複製到隨身碟根目錄。
2. 在 `.mca/claude-cli/` 底下放入可攜版 Node.js 與 Claude Code 套件
   （`node/node.exe` 以及 `npm-global/node_modules/@anthropic-ai/claude-code/`）。
3. 把 `config.json.example` 複製成 `config.json`，填入 `api_url` 與剛才註冊的序號。
4. 隱藏機件：`attrib +h +s D:\.mca`

### 4. 首次啟動

雙擊 `Mobile Claude.bat`。它會請你設定 PIN、登入 Claude、封存金庫，然後啟動 CLI。之後每次啟動就是：輸入 PIN → 伺服器驗證 → 開始工作。

PIN 限**英文字母與數字、4 碼以上** —— 因為啟動器會透過 `cmd.exe` 傳遞 PIN，其他字元會破壞管線。

## 隨身碟遺失時

```bash
python3 server/auth.py revoke 'HW:XXXXXXXXXXXX'
```

`server_key` 會被清空，金庫**永遠無法再開啟** —— 即使對方握有隨身碟又知道 PIN 也一樣。其他裝置完全不受影響，也不需要更改任何密碼。

其餘管理指令：`auth.py status`（查狀態）、`auth.py log`（查存取記錄）、`auth.py enable`（重新啟用）。

## 使用範圍與限制

- **你的憑證、你的電腦。** Anthropic 的條款允許以 OAuth 進行 Claude Code 的一般個人使用，但**禁止**把 Free/Pro/Max 方案的憑證用來代其他人發送請求。請自己用；不要拿來當成給別人使用的服務。
- **設計上必須連線。** 解鎖需要連上你的伺服器（連不上就不開，fail-closed）。
- **僅支援 Windows。** 啟動器是批次檔，序號透過 WMI 讀取。
- **開頭的啟動畫面無法隱藏** —— 那是 CLI 本身的介面。

## 授權

MIT —— 見 [LICENSE](LICENSE)。
