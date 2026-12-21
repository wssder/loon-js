#!name=DNSHE 优选 DNS 更新
#!desc=配合 Cloudflare for SaaS，在 Loon 内自动或手动切换 DNSHE 的优选 CNAME 或反代 IP（A 记录），支持多源并发拉取、自动识别运营商筛选与两阶段测速，不动 TXT 验证记录。
#!author=wssder
#!homepage=https://github.com/wssder/loon-js
#!icon=https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Cloudflare.png
[Argument]
cron_exp = input, "0 30 4 * * *", tag=定时表达式, desc=默认每天 04:30 运行，也可在插件页手动触发
mode = select, "AUTO", "CNAME", "A", tag=解析模式, desc=AUTO 同时测速 CNAME 和 IP 择优写入；CNAME 仅优选域名；A 仅优选 IPv4
cname_target = input, "saas.sin.fan,cf.090227.xyz,cloudflare.182682.xyz,cmcc.877774.xyz,cf.877771.xyz,cf.0sm.com,bestcf.onecf.eu.org", tag=优选 CNAME 列表, desc=支持填域名或域名列表链接（如 bestcf 的 .txt），多个用英文逗号(,)分隔，开启测速时自动择优
custom_api = input, "", tag=反代/优选 IP 接口, desc=AUTO/A 模式下自动拉取 IPv4 列表的 URL，支持多条链接用英文逗号(,)分隔（可留空），自动按本地运营商筛选
manual_ips = input, "", tag=手动候选 IP, desc=AUTO/A 模式下手动填入的候选 IPv4，多个用英文逗号(,)分隔
ip_count = select, "1", "2", "3", tag=写入 IP 数量, desc=仅在写入 A 记录时生效，建议选 1 避免轮询到慢节点
enable_probe = switch, true, tag=开启本地 443 测速, desc=IP 先 1 轮初筛进前 15 个，与 CNAME 统一跑 6 轮精细测速（去首轮与极值）；关闭则直接取第一条
api_key = input, "", tag=DNSHE API Key, desc=在 DNSHE 免费域名页底部「API 管理」创建（cfsd_ 开头）
api_secret = input, "", tag=DNSHE API Secret, desc=创建 API Key 时生成的 Secret
domain = input, "doctorqin.bbroot.com", tag=DNSHE 域名, desc=你在 DNSHE 领取的域名
record_name = input, "emby", tag=主机记录前缀, desc=仅修改该前缀的 A/CNAME，不触碰 TXT 验证记录
[Script]
cron {cron_exp} script-path=https://raw.githubusercontent.com/wssder/loon-js/main/Dnshe_Dns_Updater.js, tag=DNSHE优选DNS更新, timeout=180, argument={mode,cname_target,custom_api,manual_ips,ip_count,enable_probe,api_key,api_secret,domain,record_name}
