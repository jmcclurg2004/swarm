# Kali 本地实验室适配器

默认禁止执行。只允许隔离本地实验室中明确指定的私有 IPv4 范围。保留现有 .env 和数据库卷。configure.py 创建本地令牌及工具定义，register.py 将工具注册到本地 SWARM。请按 README.md 的命令设置实际实验室范围。仅支持单个 IP 的 1–32 个 TCP 端口服务发现。此范围限制不约束 SWARM 的其他工具。保护令牌、生成的工具定义和数据库备份。仍需在 Ubuntu 主机验证 Docker 构建和实际集成。

[English setup and protocol / comandos](README.md)
