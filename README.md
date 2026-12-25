# VPS Desk
> 面向 **Windows 10/11** 与 **macOS 13+（Apple Silicon / Intel）** 的 Ubuntu VPS 一键环境配置与安全远程桌面客户端（基于 Tauri v2 + Rust + React）。

---

## 自用VPS
26号补货，一般补货后不需要蹲，连着几天都是有货的
- [我用的vps](https://www.rainyun.com/MTMxNTY4Mw==_)，如果你有其他的也可以继续用，但可能需要在此一键配置基础上调整为你使用的版本。
- 请先看完L站教程，并一步步进行，避免有疏忽的点被A/发现
- 这个很多人反馈都很稳性价比高，站内其他佬的反馈随着原贴入土
  
- **选购注意事项(已有自用vps可跳过)**：
  - 绑定微信后送五折优惠券
  - 注意**强烈建议选带住宅IP的云服务器**，且**没必要**追求美国。买韩国或美国都可以。
  - **住宅家宽 IP 需在如图所示「IP 配置 → IP 类型」处手动选择图中选中的这种，默认购买的是机房 IP！！！**
  - 因为需要同时运行虚拟桌面和 Magpie（Docker）环境，不管使用哪家 VPS 都建议 **2 核 2G 内存起步（推荐 4G）**，不到 30 元。

![选择原生住宅家宽 IP](assets/vps-residential-ip.png)
<img width="586" height="267" alt="image" src="https://github.com/user-attachments/assets/490bd936-baa2-4483-a550-1eed0888e163" />
<img width="405" height="58" alt="image" src="https://github.com/user-attachments/assets/c3259e5d-a990-4c84-bd67-b4d437d1cd90" />
<img width="1435" height="278" alt="image" src="https://github.com/user-attachments/assets/371cafd9-685c-4229-87c2-831007431033" />


---



## 核心特性

### 1. 安全的 SSH 连接与实时网络状态
- **密码登录 + 系统钥匙串保存**：通过本机 OS 钥匙串（Windows 凭据管理器 / macOS Keychain）安全保存密码，不写明文。
- **主机密钥指纹校验（TOFU）**：首次连接确认主机指纹，指纹变更时高亮拦截告警。
- **出入口 IP 实时展示**：同时显示 SSH 接入的**入口 IP**、由 VPS 实测对外访问的**真实出口 IP**（支持手动刷新、出入口分离标识、一键隐藏打码与多公网 IPv4 网卡展开）及出口归属国家。
- **上下紧凑布局**：顶部汇总服务器连接、出入口 IP 与远程连接入口，下方全宽展示 7 步流程节点。

### 2. 7 步流程节点式一键配置（支持跨步骤确认）
所有安装任务在 Ubuntu 22.04 / 24.04 VPS 后台独立运行（`systemd-run` / 脱离终端进程），网络断开重连可自动续传进度；支持按顺序一键配置剩余步骤，也支持点击任意节点跨步骤执行（跳步时弹出前置节点提醒确认框）：

1. **设置工作用户**：等待 dpkg/apt 锁空闲并完成系统更新，设置主机名与 `/etc/hosts`，创建非 `root` 普通工作用户（可自定义用户名、主机名、密码与可选 `sudo` 权限）。
2. **本土化环境配置（IP 自动匹配）**：基于 VPS 真实出口 IP 自动匹配国家对应的 IANA 时区与 UTF-8 Locale，同步写入桌面会话环境。
3. **安装虚拟桌面**：部署轻量 XFCE + `xrdp` / `xorgxrdp`，强制仅监听回环 `127.0.0.1:3389`、禁止 `root` 登录桌面、断线保活，不暴露公网 3389 端口。
4. **安装 Google Chrome**：通过 Google 官方 APT 密钥环安装 `google-chrome-stable`（保留沙箱，不启用 `--no-sandbox`；ARM64 服务器自动跳过）。
5. **安装 Claude Code CLI**：为工作用户安装 Anthropic 官方校验构建版 `~/.local/bin/claude` 及 Git。
6. **安装 Magpie 环境**：
   - 在 VPS 的 Docker 环境中部署官方镜像 `ghcr.io/yetone/magpie:latest`（数据卷持久化 `magpie-config:/config`）。
   - 自动在容器内预装 **Claude Code CLI**（`magpie claude-code install`），用于 Claude 订阅 OAuth 登录与请求转发。
   - Web 控制台仅绑定 VPS 回环 `127.0.0.1:3430`（带持久化 `MAGPIE_WEB_KEY`），自动生成并实测专属网关密钥（`HTTP 200` 自检）。
   - 提供 **3 种本机 Magpie 连通方案**：
     - **方案 1：Tailscale 私有组网（推荐）** — 自动在 VPS 安装 Tailscale 并通过 `MAGPIE_ALLOW_IPS` 仅放行 `100.64.0.0/10`，开机自动加密连通。
     - **方案 2：公网 IP 直连（白名单放行）** — 自动探测本机公网 IP 并支持自定义添加多个 IP / CIDR 网段写入 `MAGPIE_ALLOW_IPS`。
     - **方案 3：本地 SSH 隧道（免开公网端口）** — 容器网关仅监听 VPS `127.0.0.1:3425`，应用内置一键开启/关闭本地 `13425` 转发端口（避开本机 Magpie 默认 `3425` 冲突）。
7. **配置 WireGuard 热点（Beta）**：
   - 在 VPS 一键部署 WireGuard 服务端（默认 UDP `51820`）与 `MASQUERADE` NAT / TCPMSS 转发，若 VPS 已启用 UFW 则自动安全放行对应 UDP 端口，并在本机自动准备 WireGuard 客户端。
   - 按钮按 **「一键配置」→「启动」→「关闭」** 流转，用于将本机 Wi-Fi 热点流量绑定至 VPS WireGuard 出口（供手机等移动设备获得与 VPS 一致的出口 IP）。
   - *注：macOS 因系统限制需在「系统设置 → 通用 → 共享 → 互联网共享」手动打开热点开关；阿里云 / 腾讯云 / AWS 等带外部安全组的云厂商需在控制台手动放行对应 UDP 端口。*

### 3. 一键安全远程桌面与本机 SSH 终端
- **Windows**：自动建立 SSH 隧道（`127.0.0.1:<随机固定端口> → 127.0.0.1:3389`），通过 Win32 内存 API 写入会话级临时凭据并拉起 `mstsc.exe` 免输密码登录，退出后自动清理。
- **macOS**：自动建立 SSH 隧道并拉起微软官方 `Windows App.app`（支持自动检测并给出 Mac App Store 安装入口与一键复制密码弹窗）。
- **一键打开本机 SSH 终端**：Windows 自动调用 Windows Terminal / PowerShell，macOS 自动调用 Terminal.app。

---

## 安全护栏

- 绝不修改 VPS 的 `/etc/ssh/sshd_config`、SSH 监听端口、`root` 密码，绝不启用或重置系统防火墙默认策略，避免误操作导致 SSH 断联。
- `xrdp`（`3389`）与 Magpie Web 控制台（`3430`）始终仅绑定 VPS 回环地址 `127.0.0.1`，不向公网暴露。
- 不使用 `--no-sandbox` 运行 Chrome；不在桌面明文文件或命令行参数中泄露登录密码。

---

## 本地开发与打包

### 环境要求
- Node.js 20+
- Rust stable toolchain（Windows 需 Visual Studio C++ Build Tools，macOS 需 Xcode Command Line Tools）
- Python 3.10+（运行远端 Agent 单元测试）

### 常用命令

```bash
# 安装前端依赖
npm install

# 运行全部测试
npm test
python -m unittest discover -s tests/remote -v
cargo test --manifest-path src-tauri/Cargo.toml

# 启动开发模式
npm run tauri dev

# 编译当前平台正式版与安装包
npx tauri build
```

### GitHub Actions 双端自动构建
项目内置 [`.github/workflows/release.yml`](.github/workflows/release.yml)，推送 `v*` 标签或在 GitHub Actions 手动触发 `workflow_dispatch`，即可自动产出：
- **Windows x64**：`.exe`（NSIS 安装包）与 `.msi`
- **macOS Apple Silicon (`aarch64-apple-darwin`)**：`.dmg`
- **macOS Intel (`x86_64-apple-darwin`)**：`.dmg`

---

## 友情链接

- [LINUX DO](https://linux.do/) — 新的理想型社区

---

## 许可

本项目采用 [PolyForm Noncommercial License 1.0.0](LICENSE)（仅限个人与非商业用途）：

- 允许个人非商业自用、学习与修改；
- **禁止任何商业用途**（包括但不限于售卖、打包进付费服务/课程或商业引流）；
- 任何复制或分发均须保留本许可协议与下方版权声明（详见 [NOTICE](NOTICE)）：

> Required Notice: Copyright (c) 2026 MiKoChanCCC (https://github.com/MiKoChanCCC) — VPS Desk (https://github.com/MiKoChanCCC/vps-desk)

