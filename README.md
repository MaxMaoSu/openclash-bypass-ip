# cn-bypass-ip

每天自动生成一份「中国大陆 + Apple、Microsoft、Google」的 IP 段列表，供 OpenClash 等 Clash 客户端把这类流量设为直连。

## 解决什么问题

代理软件默认把所有流量送进代理。国内站点绕一圈会变慢；Apple 推送、Windows 更新、Google FCM 这类需要长连接或低延迟的服务，经过代理容易断线或超时。把这几类 IP 单独列出来走直连，代理只处理该走代理的流量。

## 文件说明

`data/` 下每个文件一行一个 CIDR，可直接被 Clash 的 `ipcidr` 规则集读取。

| 文件 | 内容 |
|---|---|
| `bypass-v4.txt` / `bypass-v6.txt` | 全部来源合并去重后的完整列表，日常用这两个 |
| `cn-v4.txt` / `cn-v6.txt` | 中国大陆运营商 IP 段 |
| `apple-v4.txt` | Apple 地址，来自 ACL4SSR 的 Apple 规则集 |
| `microsoft-v4.txt` / `microsoft-v6.txt` | Microsoft 全部宣告前缀 |
| `google-v4.txt` | FCM 地址，来自 ACL4SSR 的 GoogleFCM 规则集 |
| `meta.json` | 生成时间、各来源条数与文件校验值 |

各文件当前条数以 `meta.json` 的 `counts` 字段为准。

## 数据来源

| 类别 | 来源 | 口径 |
|---|---|---|
| 中国大陆 | [gaoyifan/china-operator-ip](https://github.com/gaoyifan/china-operator-ip) 的 `ip-lists` 分支 `china.txt`、`china6.txt` | 按 BGP 归属生成的国内运营商段，上游每天更新 |
| Google | [ACL4SSR 的 GoogleFCM.list](https://github.com/ACL4SSR/ACL4SSR/blob/master/Clash/Ruleset/GoogleFCM.list) | 取该规则集的 IP-CIDR 条目，共 26 条 /32。文件里另有 18 条 DOMAIN 规则，本仓库只取 IP 部分 |
| Apple | [ACL4SSR 的 Apple.list](https://github.com/ACL4SSR/ACL4SSR/blob/master/Clash/Ruleset/Apple.list) | 取该规则集的 IP-CIDR 条目，共 10 条。文件里另有 19 条域名规则，本仓库只取 IP 部分 |
| Microsoft | RIPEstat 查 `AS8075`、`AS8068`、`AS8069`、`AS12076` | 四个 ASN 的持有者均为 Microsoft Corporation，取其宣告的全部前缀 |

ACL4SSR 的这份规则集是社区手工维护的 FCM 地址集合，没有 IPv6 条目，所以 Google 部分只有 IPv4。它是某个时间点抓取的接入地址快照：FCM 的接入 IP 由 GeoDNS 动态分配，不同地区、不同时间解析到的地址会变，而规则集里的 /32 只对应当时那一个地址。如果发现 Google 推送分流漏掉，可以参考 [Firebase 官方文档的 Hostnames to open](https://firebase.google.com/docs/cloud-messaging/network-configuration)，把实际解析到的地址补进上游规则集。

脚本对每个来源设置了最小条数校验。任一来源取数失败或条数异常时整次构建失败，仓库保留上一次的完整结果，不会出现残缺列表。

## 在 OpenClash 中使用

### 方式一：rule-provider（推荐）

在 Clash 配置里加入规则集和规则。OpenClash 用户可把下面的 `rule-providers` 写进「覆写设置」的配置合并内容，或在自定义配置文件中添加。

```yaml
rule-providers:
  cn-bypass-v4:
    type: http
    behavior: ipcidr
    format: text
    url: "https://raw.githubusercontent.com/MaxMaoSu/cn-bypass-ip/main/data/bypass-v4.txt"
    path: ./ruleset/cn-bypass-v4.yaml
    interval: 86400
  cn-bypass-v6:
    type: http
    behavior: ipcidr
    format: text
    url: "https://raw.githubusercontent.com/MaxMaoSu/cn-bypass-ip/main/data/bypass-v6.txt"
    path: ./ruleset/cn-bypass-v6.yaml
    interval: 86400

rules:
  - RULE-SET,cn-bypass-v4,DIRECT
  - RULE-SET,cn-bypass-v6,DIRECT
```

`behavior: ipcidr` 的规则集按 IP 匹配，不会触发额外的 DNS 解析。规则顺序上，把域名类规则放在这两条之前，`google.com` 等域名仍会按域名规则走代理。

`raw.githubusercontent.com` 在国内可能无法直接下载。可以换成 jsDelivr：

```text
https://cdn.jsdelivr.net/gh/MaxMaoSu/cn-bypass-ip@main/data/bypass-v4.txt
https://cdn.jsdelivr.net/gh/MaxMaoSu/cn-bypass-ip@main/data/bypass-v6.txt
```

jsDelivr 对 `@main` 有缓存，更新会比仓库晚几小时。

### 方式二：替换 OpenClash 的绕过列表

OpenClash 自带的「绕过中国大陆 IP」读取的是本地 IP 列表文件，文件名和路径随版本不同（常见为 `chnroute.txt`）。把 `bypass-v4.txt` 下载后覆盖该文件并重启 OpenClash 即可，IPv6 需要支持该选项的版本。

## 更新机制

GitHub Actions 每天北京时间 04:00 执行 `scripts/build.py`，重新拉取上游并比对。内容没有变化时不产生提交；有变化时提交一次。

本地手动生成：

```bash
python3 scripts/build.py
```

脚本只使用 Python 标准库，无需安装依赖。

## 局限

- 大陆段基于 BGP 宣告生成，覆盖率和商业 IP 库有差距，部分骨干节点地址可能缺失。
- Google 部分来自 ACL4SSR 的 GoogleFCM.list，是社区维护的快照，26 条 /32 对应的是该文件维护者收集到的接入地址，可能与当前实际连接的 IP 不一致。
- GoogleFCM 与 Apple 两个规则集都不含 IPv6，所以这两部分没有 IPv6 段，`bypass-v6.txt` 只包含大陆和 Microsoft 的段。
- Apple 部分同样是 ACL4SSR 维护的快照，覆盖的是该文件收集到的地址；Apple 的 APNs 主要落在 `17.0.0.0/8`，这条在列表里。
- Google 官方对基于 IP 的放通持保留态度，认为 IP 列表变化频繁，建议按主机名或端口放通。本仓库用于代理分流而不是防火墙，影响是分流可能滞后于 Google 的调整，所以每天同步一次。
- 本仓库只提供 IP 段，不包含域名规则。
- Microsoft 前缀包含 Azure 地址段，这部分流量同样会直连。

## License

MIT
