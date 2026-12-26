# loon-js

个人 Loon 插件与脚本集合。

## 插件列表

### DNSHE 优选 DNS 更新
配合 Cloudflare for SaaS，在 Loon 内自动或手动切换 DNSHE 的优选 CNAME 或反代 IP，支持三网分策略（每网独立优先级 1 自测 IP/网段 + 优先级 2 先域名后 IP）及三网通用兜底，不动 TXT 验证记录。

- 插件：`DNSHE_Optimal_DNS.lpx`
- 脚本：`Dnshe_Dns_Updater.js`
- 导入：https://raw.githubusercontent.com/wssder/loon-js/main/DNSHE_Optimal_DNS.lpx

### CF 优选 DNS 更新
自动识别本机运营商、支持任意优选 IP 源提取与测速，并更新 Cloudflare DNS A 记录。

- 插件：`CF_Optimal_DNS.lpx`
- 脚本：`Cf_Dns_Updater.js`
- 导入：https://raw.githubusercontent.com/wssder/loon-js/main/CF_Optimal_DNS.lpx

### Reloc Anti-Snapback
拦截 Apple Wi-Fi/蜂窝定位验证域名（gs-loc），稳定远距离虚拟定位，不影响 Apple 地图。

- 插件：`Reloc_Anti-Snapback.lpx`（纯规则，无脚本）
- 导入：https://raw.githubusercontent.com/wssder/loon-js/main/Reloc_Anti-Snapback.lpx

## 说明

- 插件参数（API 凭据、域名等）在 Loon 本地填写保存，仓库内只放默认值。
- 文件路径被已安装插件的订阅地址引用，不要随意改名或移动。
