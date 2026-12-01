# MoleSSH

MoleSSH 是远程终端与文件传输工具，包含客户端 `molessh` 和受控端程序 `molesshd`。代码支持直接 TCP 连接，以及基于 TCP 或 uTP 的 P2P 连接，并提供 SSH、SFTP、SCP 和 OpenSSH ProxyCommand 等功能。

## 源码范围

本仓库发布 MoleSSH 自身的源码与测试，以及部分第三方源码和子模块引用。部分子模块为私有仓库，只有获得相应权限才能检出，因此公开仓库无法独立构建。`CMakeLists.txt` 保留供阅读和集成参考。

有全部依赖访问权限时，可先初始化 UPnP 并跳过其内部的 log2，再递归检出其余子模块，避免重复检出 log2：

```sh
git submodule update --init 3rd/upnp
git -C 3rd/upnp config submodule.3rd/log2.update none
git submodule update --init --recursive
```

源码中的 Tracker、NTRS 和 NAT 服务默认地址为空。使用相关功能需要自行配置可用的服务地址；本仓库不提供这些服务。

## 许可证

MoleSSH 源码采用仓库中的 Apache License 2.0。其他依赖各自适用其许可证。
