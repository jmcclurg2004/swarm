# Kali 本機實驗室介接器

預設禁止執行。僅允許隔離本機實驗室中明確指定的私有 IPv4 範圍。保留既有 .env 與資料庫磁碟區。configure.py 建立本機權杖與工具定義，register.py 將工具註冊至本機 SWARM。請依 README.md 的命令設定實際實驗室範圍。僅支援單一 IP 的 1–32 個 TCP 連接埠服務探索。此範圍限制不約束 SWARM 的其他工具。保護權杖、產生的工具定義及資料庫備份。仍須在 Ubuntu 主機驗證 Docker 建置與實際整合。

[English setup and protocol / comandos](README.md)

## NetExec

新增 NetExec SMB 主機資訊與共用資源列舉工具。重新執行 configure.py，需要驗證時用 credentials.py 建立本機帳號設定，然後重建及重新建立 Kali 容器並執行 register.py。請勿在聊天輸入密碼。保留既有工具設定。不提供遠端命令執行或認證資料傾印。

## Tool bundle

工具組新增 SMBClient、RPCClient、ldapsearch、OpenSSL 與 cURL，支援範圍內單一 IP 的匿名共用資源清單、srvinfo、LDAP RootDSE、TLS 憑證與 HTTP HEAD。執行 configure.py、重建 Kali，再執行 register.py 註冊新工具。匿名存取遭拒可能是正常結果。

## Extended discovery and analysis

新增擴充套件及探索/分析操作：Certipy DC 探索、Impacket RPC 列舉、Hashcat 格式識別、WinRM 端點檢查及固定 Metasploit SMB 掃描。BloodHound 與 Responder 僅分析匯入檔案，Mimikatz 僅列出 Windows 資源。不會自動設定 BloodHound 服務、Responder 監聽、Windows 執行或密碼破解。請參閱 README.md 的限制及更新步驟。
