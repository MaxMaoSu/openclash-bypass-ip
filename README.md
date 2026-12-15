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
| `apple-v4.txt` / `apple-v6.txt` | Apple 全部宣告前缀 |
| `microsoft-v4.txt` / `microsoft-v6.txt` | Microsoft 全部宣告前缀 |
| `google-v4.txt` / `google-v6.txt` | FCM 接入点所在的 Google 网段 |
| `meta.json` | 生成时间、各来源条数与文件校验值 |

各文件当前条数以 `meta.json` 的 `counts` 字段为准。

## 数据来源

| 类别 | 来源 | 口径 |
|---|---|---|
| 中国大陆 | [gaoyifan/china-operator-ip](https://github.com/gaoyifan/china-operator-ip) 的 `ip-lists` 分支 `china.txt`、`china6.txt` | 按 BGP 归属生成的国内运营商段，上游每天更新 |
| Google | 用 Cloudflare DoH 解析 FCM 主机名，再映射到 [gstatic goog.json](https://www.gstatic.com/ipranges/goog.json) 中的官方网段 | 主机名取自 [Firebase 官方文档的 Hostnames to open](https://firebase.google.com/docs/cloud-messaging/network-configuration)：`mtalk.google.com`、`mtalk4.google.com`、`mtalk-staging.google.com`、`mtalk-dev.google.com`、`alt1-mtalk.google.com` 至 `alt8-mtalk.google.com`、`android.apis.google.com`、`device-provisioning.googleapis.com`、`firebaseinstallations.googleapis.com`。只收录包含这些接入 IP 的 Google 官方段 |
| Apple | [RIPEstat](https://stat.ripe.net/) 查 `AS714` | Apple 自治域当前宣告的全部前缀 |
| Microsoft | RIPEstat 查 `AS8075`、`AS8068`、`AS8069`、`AS12076` | 四个 ASN 的持有者均为 Microsoft Corporation，取其宣告的全部前缀 |

FCM 的各接入点共用同一批 Google 边缘段，Google 没有公布更细的划分。因此 Google 部分只有个位数条段（当前 8 条 IPv4、4 条 IPv6），覆盖 FCM 全部常用接入点；段内仍有少量 Google 其他服务。相比直接使用 `goog.json` 的全部 132 条，范围已经收窄到 FCM 实际连接用到的段。

DNS 只返回域名在解析时刻、由解析节点看到的接入 IP，不是该域名下的全部地址；GeoDNS 还会按地区返回不同接入点。脚本用官方列出的 15 个主机名尽量覆盖，并把每次解析到的段并入已有列表，不删除历史段，列表因此不会随解析位置来回变动。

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
- Google 部分取的是包含 FCM 接入 IP 的最小官方段，段内仍可能有少量其他 Google 服务。把域名规则排在 IP 规则之前时，`google.com` 等域名仍按域名规则走代理。
- FCM 主机名通过 Cloudflare DoH 解析，GeoDNS 会按解析位置返回不同接入点，脚本收录的是解析结果对应的 Google 段。Google 新增接入段时会自动跟上。
- Google 官方对基于 IP 的放通持保留态度，认为 IP 列表变化频繁，建议按主机名或端口放通。本仓库用于代理分流而不是防火墙，影响是分流可能滞后于 Google 的调整，所以每天同步一次。
- 本仓库只提供 IP 段，不包含域名规则。
- Microsoft 前缀包含 Azure 地址段，这部分流量同样会直连。

## License

MIT
