# CrossLink

CrossLink 是 macOS Apple Silicon 上的统一网络客户端。它只用一个 sing-box 核心接管系统 TUN，并在这个核心里同时承载三条可以单独开关的链路：

- **公网代理**：导入 Clash / sing-box 配置，海外流量走所选节点。
- **CorpLink**：连接已授权的企业 WireGuard 节点，只接管显式企业域名和私有网段。
- **OpenVPN**：导入企业 `.ovpn`，与公网代理共用同一个系统 TUN，不另开一套 VPN。

国内域名和中国 IP 默认直连。没有命中企业规则、OpenVPN 规则或显式代理规则的海外流量，才走公网代理。

最新版本和安装包：[GitHub Releases](https://github.com/limauriga-ux/crosslink/releases/latest)

| 项目 | 要求 |
|---|---|
| 系统 | macOS 12+ |
| 架构 | Apple Silicon arm64 |
| 签名 | ad-hoc，未公证 |

安装包 SHA-256 见对应 Release 的附件摘要；可用 `shasum -a 256` 核对下载文件。

CrossLink 只适用于组织明确允许使用第三方客户端的 CorpLink 环境。它不实现、也不绕过官方客户端的终端合规、设备姿态、EDR 或动态准入。

## 三条链路怎么分工

```text
应用流量
   |
   v
sing-box 系统 TUN
   |
   +-- 显式企业域名 / 私有网段 --> CorpLink 或 OpenVPN
   +-- 显式代理规则 ------------> 所选公网节点
   +-- 国内域名 / 中国 IP ------> 物理网卡直连
   +-- 其余公网流量 ------------> 公网代理，或在公网代理关闭时直连
```

概览页有三个独立开关。关掉其中一个，不会关掉另外两个。只有停止 CrossLink 服务，才会关闭统一核心和系统 TUN。

Windows 11 24H2 及以上版本可在「热点共享」里共享正在运行的 CrossLink TUN。需要 Wi-Fi 网卡和系统策略支持移动热点。开启前可以指定网络名称（最多 32 个 UTF-8 字节）和 WPA2 密码（8 至 63 个可打印 ASCII 字符）。点「保存到本机」后，名称和密码由当前 Windows 用户加密保存。密码留空时沿用已保存的密码；未保存的空白项会随机生成。也可以在共享中保存当前热点。清除只影响之后的连接，不会更改正在广播的密码。

在应用中切换公网代理或 OpenVPN 时，热点可能短暂断开，TUN 重建成功后会尝试用原名称和密码重新开启。关闭热点、退出应用或共享出口不可用时不会自动开启。只有在获得授权时才向可信设备共享；接入设备可能访问企业资源，但不会获得浏览器登录态、客户端证书或设备身份。

| 开关 | 打开 | 关闭 |
|---|---|---|
| 公网代理 | 未命中的海外流量走所选节点 | 这些流量改走直连，公网 DNS 改走物理网卡上的加密 DNS |
| CorpLink | 连接所选企业节点 | 只拆除企业隧道 |
| OpenVPN | 连接已导入的企业 Profile | 只断开 OpenVPN |

OpenVPN 需要账号或浏览器认证时，开关会打开认证页，不会用空凭据假装已连接。

概览页的卡片布局、拖拽调整和恢复默认见下文「概览布局」。路由组、出口详情默认收起，展开后可查看完整内容。

企业流量失败时保持失败，不会悄悄改走公网代理或直连。公网节点故障只影响走该节点的流量，不会拆掉国内直连、CorpLink 或 OpenVPN。

## 路由顺序

开启国内直连后，域名库和 IP 库首次使用随包数据。自动更新默认关闭；可在设置页「国内规则集」打开「自动检查更新」（每 24 小时检查，失败保留原库并一小时后重试），或随时点「立即更新」手动刷新。更新不需要重启 VPN，也不影响已连接链路。设置页分别显示两个文件的上次成功检查时间和最近错误。macOS 系统服务的缓存位于 `/private/var/db/io.github.limauriga.crosslink/rulesets`。

显式规则始终优先于国内库：

```text
系统保护
→ 本地前置规则
→ OpenVPN 显式企业路由
→ 订阅规则
→ 本地后置规则
→ 国内域名 / 中国 IP 直连
→ 私网直连
→ 公网默认出口
```

因此，把某个国内网站显式指向代理节点时，国内库不会把它改回直连。把某个企业域名显式设为 `DIRECT` 时，这一条精确 `DOMAIN` 规则优先于更宽的 OpenVPN 或 CorpLink 域名后缀；`DOMAIN-SUFFIX` 直连规则不会覆盖企业 claim。

CorpLink 不接管公网。服务端下发的公网 CIDR 会被忽略，私有、链路本地和 CGNAT 网段照常进入企业链路。服务端下发的域名按三条规则自动判定，不需要为每个业务域名手写 `CORP` 规则：

1. 本地规则显式指向 `CORP` 的域名，始终接受。
2. 与已导入 OpenVPN Profile 属于同一组织根域的域名（`vpn.corp.example` 与 `corp.example` 同属 `corp.example`），自动接受。
3. 其余域名用企业 DNS 解析一次：只有解析结果是私有、链路本地或 CGNAT 地址才接受；返回公网地址或解析失败，一律拒绝。

第 3 条就是不让公司把 Google、YouTube、共享 CDN 的域名一起下发时分流被撑宽。企业换域名或新增内部服务后，重连一次即重新判定；判定失败按拒绝处理，绝不回退到公网解析。

第 1、2 条接受的域名如果实际解析到公网地址，仍然会进入企业链路（规则或组织根域已经替它做了决定），但它会出现在概览页「连接诊断」的「被企业链路接管的公网域名」一列，日志同时打印 `WARNING claimed domains with public answers`。这里列出的域名需要在本地规则里补一条 `DIRECT`，否则这些公网地址会经过企业链路，可能不通。

## 公网代理

“公网代理”页面可以在本机导入：

- Clash / Mihomo YAML
- sing-box JSON
- HTTPS 订阅

远程配置里的 TUN、DNS、控制 API 和脚本不会进入运行配置。`select` 和 `url-test` 组会保留。无法等价转换的规则会在导入报告里列出，而不是静默丢弃。

订阅和本地策略分开保存，更新订阅不会覆盖本地规则：

```text
~/.crosslink/proxy.json          导入后的代理配置
~/.crosslink/proxy-state.json    节点选择
~/.crosslink/rules.json          本地前置 / 后置规则
```

本地规则支持域名、CIDR、进程、端口和网络类型，目标可以是代理节点、`DIRECT`、`REJECT`、`CORP` 或 `OPENVPN`。

## 概览布局

企业连接状态与节点列表位于左侧 **CorpLink** 页面，不再占用概览卡片。概览页默认使用紧凑布局，长文本和路由详情按需展开。点右上角「编辑布局」后，可拖动模块名排序，也可拖动卡片左右边界切换半宽 / 全宽、拖动底部边界调整高度（双击底部恢复自动高度）。布局保存在本机，可随时恢复默认。

## DNS

普通公网查询默认走加密 DoH；本地明文 DNS 回退只在下列条件下发生。

- 国内直连域名使用物理网卡上的阿里 DoH，CDN 定位和直连出口一致。
- 其他公网域名通过所选代理访问 Cloudflare / Google DoH。代理 DoH 会在默认组和有限个其他节点之间回退，不绑定死一个手选节点。
- 公网和国内 DoH 返回 NXDOMAIN（或 A/AAAA 无地址答案）时，才会回退询问当前物理接口的系统 DNS（优先保存的手动 DNS，其次 DHCP option 6，明文 UDP/53）。只采纳私有、CGNAT 和 ULA 地址；回环、链路本地、公网地址和 DoH 传输错误都不回退。内部主机名会先经公网 DoH 得到 NXDOMAIN 后再问本地 DNS。本地 DNS 结果随物理网卡变化在数秒内刷新，不会长期固定在公司 Wi-Fi 的旧 DNS 上。
- 启动预检同时探测默认 DoH 与物理网卡上的国内 DoH：公网节点全部不可用时，只要物理网卡上的国内 DoH 可用，统一核心和 TUN 仍会启动（公网节点单独标记为故障），不会拆掉国内直连、CorpLink 或 OpenVPN。
- CorpLink 和 OpenVPN 只解析各自声明的企业域名；同后缀同时归属两条隧道时，OpenVPN 静态 DNS 失败会自动改用当前 CorpLink 隧道的企业 DNS，不会回退到公网 DNS。
- 代理服务器和控制面主机名使用物理网卡上的小范围 bootstrap DNS，避免被自己的 TUN 截住。
- 系统 TUN 运行期间，macOS 系统 DNS 会临时指向 TUN 内 DNS（`172.30.77.2`，随 `tun.ip` 递增），确保 `mDNSResponder` 的查询也进入统一核心而不是绕过 TUN 走物理网卡 DNS；停止服务、关闭 TUN 或守护进程重启时会恢复原来的 DNS 配置。

## OpenVPN

OpenVPN 是同一个 sing-box 核心里的客户端端点，不会创建第二块系统 TUN。导入时只接受连接所需的客户端、TLS、路由、DNS 和认证选项；脚本、插件和未知指令会被拒绝。

OpenVPN 只能接管 Profile 里显式声明的私有路由和企业域名。`0.0.0.0/0` 和公网 CIDR 会被丢弃，服务器临时推送的路由也不能让它接管公网。与 CorpLink 重叠的企业网段和域名，由 OpenVPN 接管。

勾选「记住账号密码」后，固定的用户名和密码保存在这台 Mac 的本机存储中，不写入 `config.json`。一次性验证码不保存。概览开关不会自动打开网页；出现认证请求后，点击「打开网页认证」。

## 数据与服务

```text
~/.crosslink                                             用户数据
/Library/PrivilegedHelperTools/io.github.limauriga.crosslink.daemon
/Library/LaunchDaemons/io.github.limauriga.crosslink.daemon.plist
```

配置、会话、Profile 和规则文件权限为 `0600`，数据目录权限为 `0700`。CorpLink 的 TLS 证书校验默认开启。

`utun` 序号只是接口名字，不是优先级。系统按最长前缀选路，所以企业网段可以和 CrossLink 的公网捕获路由共存。另一套 VPN 如果同时发布 `/0` 或 `/1` 公网路由，才会冲突。

## 从源码构建

需要 macOS 12+、Go 1.26+、Node.js 20+ 和 Wails v3。

```bash
go install github.com/wailsapp/wails/v3/cmd/wails3@v3.2.0
./scripts/build_wails.sh --target darwin --arch arm64
```

产物在 `dist/`。发布构建使用：

```text
with_gvisor,with_quic,with_wireguard,with_openvpn,with_utls,badlinkname,tfogo_checklinkname0
```

当前固定 `sing-box v1.14.9`。上游锁定的部分网络依赖为 Go 伪版本，因此稳定版构建需发布者显式设置 `ALLOW_PRERELEASE_NETWORK_DEPS=1`。

## 许可

CrossLink 按根目录 `LICENSE` 中的 GPL v3-or-later 发布，并保留 sing-box 的下游命名和关联条件。第三方组件见 `NOTICE`。

CrossLink 与 sing-box、MetaCubeX、字节跳动、BytePlus、火山引擎均无官方关联。
