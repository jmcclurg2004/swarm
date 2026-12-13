# Kali 本地实验室适配器

默认禁止执行。只允许隔离本地实验室中明确指定的私有 IPv4 范围。保留现有 .env 和数据库卷。configure.py 创建本地令牌及工具定义，register.py 将工具注册到本地 SWARM。请按 README.md 的命令设置实际实验室范围。仅支持单个 IP 的 1–32 个 TCP 端口服务发现。此范围限制不约束 SWARM 的其他工具。保护令牌、生成的工具定义和数据库备份。仍需在 Ubuntu 主机验证 Docker 构建和实际集成。

[English setup and protocol / comandos](README.md)

## NetExec

新增 NetExec SMB 主机信息及共享枚举工具。重新运行 configure.py，需要认证时用 credentials.py 创建本地账号配置，然后重新构建和创建 Kali 容器并运行 register.py。不要在聊天中输入密码。保留已有工具设置。不提供远程命令执行或凭据转储。

## Tool bundle

工具包新增 SMBClient、RPCClient、ldapsearch、OpenSSL 和 cURL，支持范围内单个 IP 的匿名共享列表、srvinfo、LDAP RootDSE、TLS 证书和 HTTP HEAD。运行 configure.py，重新构建 Kali，再运行 register.py 注册新工具。匿名访问被拒绝可能是正常结果。

## Extended discovery and analysis

新增扩展软件包及发现/分析操作：Certipy DC 发现、Impacket RPC 枚举、Hashcat 格式识别、WinRM 端点检查和固定的 Metasploit SMB 扫描。BloodHound 与 Responder 仅分析导入文件，Mimikatz 仅列出 Windows 资源。不会自动配置 BloodHound 服务、Responder 监听、Windows 执行或密码破解。请参阅 README.md 的限制和更新步骤。
