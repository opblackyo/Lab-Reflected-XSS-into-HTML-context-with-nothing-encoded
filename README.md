# Lab: Reflected XSS into HTML context with nothing encoded

> **難度**：APPRENTICE  
> **來源**：[PortSwigger Web Security Academy](https://portswigger.net/web-security/cross-site-scripting/reflected/lab-html-context-nothing-encoded)

---

## 漏洞說明

本 Lab 示範最基礎的 **Reflected XSS（反射型跨站腳本攻擊）**。

伺服器將使用者輸入的搜尋關鍵字直接嵌入 HTML 回應中，**未進行任何字元編碼或過濾**，導致攻擊者可在受害者瀏覽器中執行任意 JavaScript。

---

## 攻擊流程

1. 開啟 Lab 首頁的搜尋框
2. 輸入以下 Payload 並按下 **Search**：

```html
<script>alert(document.domain)</script>
```

3. 伺服器將 Payload 原封不動地嵌回 HTML，瀏覽器解析並執行 `<script>` 標籤
4. 彈出 `alert` 對話框，Lab 標記為 **Solved**

---

## 檢測腳本 `xss_lab1.py`

自動化腳本，發送 XSS Payload 並透過字串比對驗證回應是否存在未編碼的反射。

### 環境需求

- Python 3.x（無需第三方套件）

### 建立虛擬環境

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

### 執行

```powershell
python xss_lab1.py https://<YOUR-LAB-ID>.web-security-academy.net/
```

### 腳本輸出範例

```
============================================================
XSS 反射檢測 — Reflected XSS (HTML context, no encoding)
============================================================
目標 URL : https://xxxx.web-security-academy.net/
Payload  : <script>alert(document.domain)</script>
請求 URL : https://xxxx.web-security-academy.net/?search=%3Cscript%3Ealert%28document.domain%29%3C%2Fscript%3E
------------------------------------------------------------
HTTP 狀態碼 : 200

[漏洞確認] 回應中發現未編碼的 Payload！存在 Reflected XSS 漏洞：
       <script>alert(document.domain)</script>

結論：✅ XSS Payload 被直接反射回前端，未進行任何編碼或過濾。
     攻擊者可藉此在受害者瀏覽器中執行任意 JavaScript。
```

### 檢測邏輯

| 判斷條件 | 意義 |
|---------|------|
| 回應 body 包含原始 `<script>alert(...)` | ✅ 漏洞確認，Payload 未被編碼 |
| 回應 body 包含 `&lt;script&gt;` 等編碼 | 🛡️ 有防護，輸入已被轉義 |
| 兩者皆無 | ❓ 路徑或參數名稱可能有誤 |

---

## 防禦建議

| 方式 | 說明 |
|------|------|
| **HTML 實體編碼** | 輸出到 HTML 前將 `<`, `>`, `"`, `'`, `&` 轉為對應實體 |
| **Content Security Policy (CSP)** | 限制可執行腳本來源 |
| **輸入驗證** | 拒絕或清理含有 `<script>` 的輸入 |

---

## 檔案結構

```
.
├── xss_lab1.py      # XSS 自動化檢測腳本
├── README.md        # 本說明文件
└── ATTACK_REPORT.md # 攻擊報告
```
