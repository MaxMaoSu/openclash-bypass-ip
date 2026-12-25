# openclash-bypass-ip

每天同步一次，生成两份供 OpenClash 使用的 IP 段列表，按 `behavior: ipcidr` 引用。

## 地址

| 文件 | 地址 |
|---|---|
| bypass-v4.txt | <https://cdn.jsdelivr.net/gh/MaxMaoSu/openclash-bypass-ip@main/data/bypass-v4.txt> |
| bypass-v6.txt | <https://cdn.jsdelivr.net/gh/MaxMaoSu/openclash-bypass-ip@main/data/bypass-v6.txt> |

## 数据来源

| 类别 | 来源 | 说明 |
|---|---|---|
| 中国大陆 | [gaoyifan/china-operator-ip](https://github.com/gaoyifan/china-operator-ip) 的 `china.txt`、`china6.txt` | 按 BGP 归属生成的国内运营商段，上游每天更新 |
| Google FCM | [cagedbird043/fcm-hosts-next](https://github.com/cagedbird043/fcm-hosts-next) 的 `fcm_dual.hosts` | 每天更新 4 次，IPv4 与 IPv6 双栈；在大陆按 TCP 5228 的 RTT 和丢包实测选出各 12 个 PoP，转成 /32 与 /128 |
| Apple | [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat/blob/meta/asn/AS714.list) 的 `asn/AS714.list` | Apple 的 AS714 宣告段，41 条 IPv4 与 101 条 IPv6，每天更新 |
| Microsoft 365 | 微软官方 [Microsoft 365 端点接口](https://learn.microsoft.com/en-us/microsoft-365/enterprise/microsoft-365-ip-web-service)（`endpoints.office.com`） | 汇总所有端点的 `ips`，覆盖 Exchange Online、SharePoint/OneDrive、Teams 与 Microsoft 365 Common，实测 33 条 IPv4 与 59 条 IPv6 |
| 局域网与保留地址 | [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat/blob/meta/geo/geoip/private.list) 的 `geo/geoip/private.list` | IANA 特殊用途地址（私有网段、回环、链路本地、CGNAT、组播与广播等），与 Loyalsoldier `lancidr` 内容相同；剔除 Clash/mihomo 与 Surge 的 IPv4 fake-ip `198.18.0.0/15`，以及 mihomo 文档示例的 IPv6 fake-ip `fdfe:dcba:9876::/64` |

所有来源的条目（含后续新增的上游）都会先在 `scripts/build.py` 的 `normalize()` 里做精确聚合，只合并相邻或重叠网段，再分别写入 `bypass-v4.txt` 与 `bypass-v6.txt`。

## 更新

GitHub Actions 每天北京时间 04:00 运行 `scripts/build.py`，内容无变化时不提交。任一上游取数失败或条数低于阈值时整次构建失败，仓库保留上一次的完整结果。

## License

MIT
