# cn-bypass-ip

每天同步一次，生成两份供 OpenClash 使用的 IP 段列表，按 `behavior: ipcidr` 引用。

## 地址

| 文件 | 内容 | 地址 |
|---|---|---|
| bypass-v4.txt | 大陆、Google FCM、Apple 合并去重后的 IPv4 段 | <https://cdn.jsdelivr.net/gh/MaxMaoSu/cn-bypass-ip@main/data/bypass-v4.txt> |
| bypass-v6.txt | 大陆 IPv6 段 | <https://cdn.jsdelivr.net/gh/MaxMaoSu/cn-bypass-ip@main/data/bypass-v6.txt> |

## 数据来源

| 类别 | 来源 | 说明 |
|---|---|---|
| 中国大陆 | [gaoyifan/china-operator-ip](https://github.com/gaoyifan/china-operator-ip) 的 `china.txt`、`china6.txt` | 按 BGP 归属生成的国内运营商段，上游每天更新 |
| Google FCM | [ACL4SSR 的 GoogleFCM.list](https://github.com/ACL4SSR/ACL4SSR/blob/master/Clash/Ruleset/GoogleFCM.list) | 只取 IP-CIDR 条目，26 条 /32，无 IPv6 |
| Apple | [ACL4SSR 的 Apple.list](https://github.com/ACL4SSR/ACL4SSR/blob/master/Clash/Ruleset/Apple.list) | 只取 IP-CIDR 条目，10 条，无 IPv6 |

Google FCM 与 Apple 来自社区维护的快照，接入地址由 GeoDNS 动态分配，可能与当前实际解析结果存在差异。两个规则集都不含 IPv6，所以 `bypass-v6.txt` 只有大陆段。

## 更新

GitHub Actions 每天北京时间 04:00 运行 `scripts/build.py`，内容无变化时不提交。任一上游取数失败或条数低于阈值时整次构建失败，仓库保留上一次的完整结果。

## License

MIT
