# Kali 本機實驗室介接器

預設禁止執行。僅允許隔離本機實驗室中明確指定的私有 IPv4 範圍。保留既有 .env 與資料庫磁碟區。configure.py 建立本機權杖與工具定義，register.py 將工具註冊至本機 SWARM。請依 README.md 的命令設定實際實驗室範圍。僅支援單一 IP 的 1–32 個 TCP 連接埠服務探索。此範圍限制不約束 SWARM 的其他工具。保護權杖、產生的工具定義及資料庫備份。仍須在 Ubuntu 主機驗證 Docker 建置與實際整合。

[English setup and protocol / comandos](README.md)
