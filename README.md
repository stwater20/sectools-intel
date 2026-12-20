# SecTools Intel · 威脅指標比對

[![IOC 威脅指標比對｜SecTools Intel](./share.png)](https://intel.sectools.tw/)

[開啟工具](https://intel.sectools.tw/) · 繁體中文 · 靜態網站 · 不需要 API 金鑰

從通報、釣魚信件或資料表擷取指標，正規化常見中和寫法、合併重複項目、保留出現次數及前十個原文行號。在瀏覽器將完整主機名稱或 IPv4 與預先下載的清單比對。點選結果可檢查依據、來源、網址特徵。預設匯出遮蔽網址路徑、帳密和查詢參數，IP 和網域仍可辨識。

## 從結果回到原文

狀態、類型與文字搜尋可以交叉使用。類型下方的短條表示該類型在目前狀態與搜尋結果中的占比。點選結果中的行號會跳回輸入框並選取該行。調查摘要以目前所有符合項目計算，僅列數量、公開與自訂清單重疊情形和索引資訊，不包含原文、指標、行號及搜尋詞。

## 和其他工具如何取捨

| 工具 | 強項 | 這裡的做法 |
|---|---|---|
| [VirusTotal Search](https://docs.virustotal.com/docs/searching) | IP、網域、雜湊與網址的線上資料集和報告 | 預載公開資料快照，輸入內容不會逐筆送往第三方。只有確認外部查詢後才交付單一指標。 |
| [SecTools IOC Extractor](https://tools.sectools.tw/) | 從非結構化文字整理指標 | 抽取後可交叉比對自訂清單，回查行號並批次匯出。 |

- 不執行檔案、不連至輸入的網址、不追蹤短網址目的地。網域命中不等於頁面已判定惡意。沒有命中也不能證明安全。
- 支援每批 2 MB 以內的 UTF-8 文字檔與 3,000 個不同輸入。CSV 和 JSON 以文字擷取。自訂清單可含 20,000 個項目，留在分頁記憶體。IPv6 和 MD5、SHA-1、SHA-256 僅比對自訂清單。
- 保留位址及範例網域只對自訂清單比對。初始示範使用兩筆明示的模擬命中，按一般「開始比對」會回到真實來源。
- 服務經 Cloudflare 與 GitHub Pages 傳遞，網站主機仍會看見一般網頁請求。機密材料請先在可信任的本機環境自行部署。紙本、下載檔、剪貼簿及外部查詢需自行管理。

## 資料與授權

- [PhishIndex](https://github.com/PhishIndex/phishindex-blocklist) 的網域清單、IP 記錄服務及短網址，含 PhishIndex Threat Intelligence、[PhishDestroy](https://github.com/phishdestroy/destroylist)、[PhishTank](https://phishtank.com/) 及 [URLAbuse](https://urlabuse.com/) 的衍生資料。URLAbuse 使用 [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)。保留 [MIT 聲明](data/PhishIndex-LICENSE.txt) 和 [上游授權](data/external_licenses.txt)。
- [IPsum](https://github.com/stamparm/ipsum)（The Unlicense）僅採用收錄於三份以上來源的公開 IPv4，來源重疊數不等同於惡意機率。
- scripts/update.py 將資料正規化及去重，索引只保留 SHA-256 前 128 位與分類代碼。排序後每筆 17 bytes，另存統計和校驗值至 data/meta.json。資料量異常時保留上次成功部署。截短摘要用於緊湊查表，請勿視為匿名化。
- GitHub Actions 每 6 小時於 runner 重建後直接發布，不會為每次更新累積大型 Git 物件。手動執行 Publish Pages 也會更新。一般程式推送使用已檢入的快照。正式頁面以 SRI 與 CSP 限制腳本。

## 開發

在專案根目錄執行以下指令，使用現代瀏覽器開啟 http://localhost:8080/ 。

~~~sh
python3 -B scripts/update.py
node --test tests/*.test.js
python3 -m http.server 8080 --bind 127.0.0.1
~~~
