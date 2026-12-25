#!/usr/bin/env python3
"""汇总大陆与常用境外厂商的 IP 段，生成 OpenClash 绕过使用的 CIDR 列表。

设计要点：
- 只依赖标准库，任何环境可直接运行。
- 任一上游失败则整体失败、不写文件，避免把残缺列表发布出去。
- 只输出合并后的 bypass-v4.txt / bypass-v6.txt，各来源的中间结果只用于校验条数，不落盘。
- 所有来源（含以后新增的上游）先经 normalize() 做精确聚合，只合并相邻或重叠网段，不扩大覆盖范围。
- 输出排序稳定，内容未变化时不重写文件，GitHub Actions 因此不会产生空提交。
"""

from __future__ import annotations

import ipaddress
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
UA = "openclash-bypass-ip/1.0 (+https://github.com/MaxMaoSu/openclash-bypass-ip)"

CN_URL_V4 = "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt"
CN_URL_V6 = "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china6.txt"
FCM_HOSTS_URL = (
    "https://raw.githubusercontent.com/cagedbird043/fcm-hosts-next/main/fcm_dual.hosts"
)
APPLE_ASN_URL = (
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/asn/AS714.list"
)
# 微软要求带 clientrequestid 标识调用方，取值任意 GUID，固定一个便于跟踪。
M365_ENDPOINTS_URL = (
    "https://endpoints.office.com/endpoints/worldwide"
    "?clientrequestid=3f6a1b8e-9c2d-4e7a-8b5f-1d4c6e9a2f70"
)
PRIVATE_URL = (
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/private.list"
)
# Clash/mihomo 与 Surge 的 IPv4 fake-ip 都用 198.18.0.0/15；mihomo 文档示例的 IPv6 fake-ip 是
# fdfe:dcba:9876::/64。这些地址放进绕过列表会与 fake-ip 冲突，需要从 private 列表里剔除。
FAKE_IP_NETWORKS = (
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("fdfe:dcba:9876::/64"),
)

# 每个来源的最小条数，低于此值视为上游异常，宁可失败也不发布空列表。
MIN_COUNTS = {
    "cn-v4": 3000,
    "cn-v6": 800,
    "fcm-v4": 8,
    "fcm-v6": 8,
    "apple-v4": 3,
    "apple-v6": 3,
    "microsoft-v4": 20,
    "microsoft-v6": 30,
    "private-v4": 10,
    "private-v6": 8,
}

# 早期版本写进 data/ 的中间文件，构建时一并清理，仓库里只保留两个成品。
OBSOLETE = (
    "cn-v4.txt",
    "cn-v6.txt",
    "google-v4.txt",
    "google-v6.txt",
    "apple-v4.txt",
    "apple-v6.txt",
    "microsoft-v4.txt",
    "microsoft-v6.txt",
    "meta.json",
)


class BuildError(RuntimeError):
    pass


def fetch(url: str, retries: int = 3, headers: dict[str, str] | None = None) -> bytes:
    last_error: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            request_headers = {"User-Agent": UA}
            if headers:
                request_headers.update(headers)
            req = urllib.request.Request(url, headers=request_headers)
            with urllib.request.urlopen(req, timeout=60) as resp:
                if resp.status != 200:
                    raise BuildError(f"{url} 返回 HTTP {resp.status}")
                return resp.read()
        except (urllib.error.URLError, TimeoutError, BuildError) as exc:
            last_error = exc
            if attempt < retries:
                time.sleep(2 ** attempt)
    raise BuildError(f"获取失败 {url}: {last_error}")


def parse_cidr_text(raw: bytes, source: str) -> list[ipaddress._BaseNetwork]:
    nets: list[ipaddress._BaseNetwork] = []
    for line_no, line in enumerate(raw.decode("utf-8").splitlines(), 1):
        text = line.split("#", 1)[0].strip()
        if not text:
            continue
        try:
            nets.append(ipaddress.ip_network(text, strict=False))
        except ValueError as exc:
            raise BuildError(f"{source} 第 {line_no} 行非法 CIDR {text!r}: {exc}") from exc
    if not nets:
        raise BuildError(f"{source} 未解析到任何 CIDR")
    return nets


def parse_hosts(raw: bytes, source: str) -> list[ipaddress._BaseNetwork]:
    """解析 hosts 行，每行取第一个字段作为 IP 并转成 /32 或 /128，忽略注释与空行。"""
    nets: list[ipaddress._BaseNetwork] = []
    for line_no, line in enumerate(raw.decode("utf-8").splitlines(), 1):
        text = line.split("#", 1)[0].strip()
        if not text:
            continue
        token = text.split()[0]
        try:
            nets.append(ipaddress.ip_network(token, strict=False))
        except ValueError as exc:
            raise BuildError(f"{source} 第 {line_no} 行非法 IP {token!r}: {exc}") from exc
    if not nets:
        raise BuildError(f"{source} 未解析到任何 IP")
    return nets


def parse_m365_endpoints(raw: bytes, source: str) -> list[ipaddress._BaseNetwork]:
    """解析微软 Microsoft 365 端点接口，汇总各端点的 ips 字段。"""
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BuildError(f"{source} 不是合法 JSON: {exc}") from exc
    if not isinstance(data, list):
        raise BuildError(f"{source} 顶层不是数组")
    nets: list[ipaddress._BaseNetwork] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        for value in item.get("ips") or ():
            try:
                nets.append(ipaddress.ip_network(value, strict=False))
            except ValueError as exc:
                raise BuildError(f"{source} 含非法 CIDR {value!r}: {exc}") from exc
    if not nets:
        raise BuildError(f"{source} 未解析到任何 CIDR")
    return nets


def remove_excluded(
    nets: list[ipaddress._BaseNetwork], excluded: tuple[ipaddress._BaseNetwork, ...]
) -> list[ipaddress._BaseNetwork]:
    """从网段中剔除指定网段，被部分覆盖的网段按地址范围拆分。"""
    kept: list[ipaddress._BaseNetwork] = []
    for net in nets:
        pieces = [net]
        for block in excluded:
            next_pieces = []
            for piece in pieces:
                if piece.version != block.version:
                    next_pieces.append(piece)
                elif piece == block or piece.subnet_of(block):
                    continue
                elif block.subnet_of(piece):
                    next_pieces.extend(piece.address_exclude(block))
                else:
                    next_pieces.append(piece)
            pieces = next_pieces
        kept.extend(pieces)
    return kept


def split_family(nets: list[ipaddress._BaseNetwork]) -> tuple[list, list]:
    v4 = [n for n in nets if n.version == 4]
    v6 = [n for n in nets if n.version == 6]
    return v4, v6


def normalize(nets: list[ipaddress._BaseNetwork]) -> list[ipaddress._BaseNetwork]:
    """聚合相邻网络并稳定排序，保证同一份输入永远产出同一份输出。"""
    collapsed = list(ipaddress.collapse_addresses(nets))
    return sorted(collapsed, key=lambda n: (n.version, int(n.network_address), n.prefixlen))


def check_min(name: str, nets: list) -> None:
    minimum = MIN_COUNTS.get(name)
    if minimum is not None and len(nets) < minimum:
        raise BuildError(f"{name} 只有 {len(nets)} 条，低于下限 {minimum}，判定上游异常")


def render(nets: list[ipaddress._BaseNetwork]) -> str:
    return "".join(f"{net}\n" for net in nets)


def main() -> int:
    print("拉取大陆 IP 列表（gaoyifan/china-operator-ip）")
    cn_v4, cn_v6 = split_family(
        parse_cidr_text(fetch(CN_URL_V4), "china.txt")
        + parse_cidr_text(fetch(CN_URL_V6), "china6.txt")
    )

    print("拉取 FCM 双栈 hosts（cagedbird043/fcm-hosts-next）")
    fcm_v4, fcm_v6 = split_family(parse_hosts(fetch(FCM_HOSTS_URL), "fcm_dual.hosts"))

    print("拉取 Apple ASN 段（MetaCubeX/meta-rules-dat AS714）")
    apple_v4, apple_v6 = split_family(parse_cidr_text(fetch(APPLE_ASN_URL), "AS714.list"))

    print("拉取 Microsoft 365 端点（微软官方接口）")
    m365_v4, m365_v6 = split_family(
        parse_m365_endpoints(fetch(M365_ENDPOINTS_URL), "Microsoft 365 endpoints")
    )

    print("拉取局域网与保留地址（MetaCubeX/meta-rules-dat private）")
    priv_v4, priv_v6 = split_family(
        remove_excluded(
            parse_cidr_text(fetch(PRIVATE_URL), "private.list"),
            FAKE_IP_NETWORKS,
        )
    )

    # 各来源只用来做条数校验，不单独输出文件。
    sources = {
        "cn-v4": cn_v4,
        "cn-v6": cn_v6,
        "fcm-v4": fcm_v4,
        "fcm-v6": fcm_v6,
        "apple-v4": apple_v4,
        "apple-v6": apple_v6,
        "microsoft-v4": m365_v4,
        "microsoft-v6": m365_v6,
        "private-v4": priv_v4,
        "private-v6": priv_v6,
    }
    for name, nets in sources.items():
        normalized = normalize(nets)
        print(f"  {name}: {len(normalized)}")
        check_min(name, normalized)

    bypass_v4 = normalize(cn_v4 + fcm_v4 + apple_v4 + m365_v4 + priv_v4)
    bypass_v6 = normalize(cn_v6 + fcm_v6 + apple_v6 + m365_v6 + priv_v6)
    print(f"  bypass-v4: {len(bypass_v4)}")
    print(f"  bypass-v6: {len(bypass_v6)}")

    outputs = {
        "bypass-v4.txt": render(bypass_v4),
        "bypass-v6.txt": render(bypass_v6),
    }

    DATA_DIR.mkdir(parents=True, exist_ok=True)

    changed = [
        name
        for name, content in outputs.items()
        if not (DATA_DIR / name).exists()
        or (DATA_DIR / name).read_text(encoding="utf-8") != content
    ]
    obsolete = [name for name in OBSOLETE if (DATA_DIR / name).exists()]

    if not changed and not obsolete:
        print("IP 列表无变化，不写文件。")
        return 0

    for name in obsolete:
        (DATA_DIR / name).unlink()
        print(f"  删除中间文件 {name}")

    for name in changed:
        target = DATA_DIR / name
        tmp = target.with_suffix(target.suffix + ".tmp")
        tmp.write_text(outputs[name], encoding="utf-8")
        os.replace(tmp, target)
        print(f"  写入 {name}（{outputs[name].count(chr(10))} 条）")

    print("IP 列表已更新。")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BuildError as exc:
        print(f"构建失败：{exc}", file=sys.stderr)
        sys.exit(1)
