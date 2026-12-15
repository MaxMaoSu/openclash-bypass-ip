#!/usr/bin/env python3
"""汇总大陆与常用境外厂商的 IP 段，生成 OpenClash 绕过使用的 CIDR 列表。

设计要点：
- 只依赖标准库，任何环境可直接运行。
- 任一上游失败则整体失败、不写文件，避免把残缺列表发布出去。
- 输出排序稳定，内容未变化时不重写文件，GitHub Actions 因此不会产生空提交。
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
UA = "cn-bypass-ip/1.0 (+https://github.com/MaxMaoSu/cn-bypass-ip)"

CN_URL_V4 = "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt"
CN_URL_V6 = "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china6.txt"
GOOG_RULE_URL = (
    "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/refs/heads/master/Clash/Ruleset/GoogleFCM.list"
)
RIPE_URL = "https://stat.ripe.net/data/announced-prefixes/data.json?resource={asn}"

APPLE_ASNS = ("AS714",)
MICROSOFT_ASNS = ("AS8075", "AS8068", "AS8069", "AS12076")

# 每个来源的最小条数，低于此值视为上游异常，宁可失败也不发布空列表。
MIN_COUNTS = {
    "cn-v4": 3000,
    "cn-v6": 800,
    "google-v4": 20,
    "apple-v4": 1,
    "apple-v6": 1,
    "microsoft-v4": 500,
    "microsoft-v6": 50,
}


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


def parse_rule_list(raw: bytes, source: str) -> list[ipaddress._BaseNetwork]:
    """解析 Clash 规则集，只取 IP-CIDR / IP-CIDR6 条目，忽略 DOMAIN 等规则。"""
    nets: list[ipaddress._BaseNetwork] = []
    for line_no, line in enumerate(raw.decode("utf-8").splitlines(), 1):
        text = line.split("#", 1)[0].strip()
        if not text:
            continue
        parts = [part.strip() for part in text.split(",")]
        if parts[0] not in ("IP-CIDR", "IP-CIDR6") or len(parts) < 2:
            continue
        try:
            nets.append(ipaddress.ip_network(parts[1], strict=False))
        except ValueError as exc:
            raise BuildError(f"{source} 第 {line_no} 行非法 CIDR {parts[1]!r}: {exc}") from exc
    if not nets:
        raise BuildError(f"{source} 未解析到任何 IP-CIDR")
    return nets


def parse_ripe_asn(asn: str) -> list[ipaddress._BaseNetwork]:
    raw = fetch(RIPE_URL.format(asn=asn))
    try:
        prefixes = json.loads(raw.decode("utf-8"))["data"]["prefixes"]
    except (ValueError, KeyError) as exc:
        raise BuildError(f"RIPEstat {asn} 结构异常: {exc}") from exc
    nets = [ipaddress.ip_network(p["prefix"], strict=False) for p in prefixes]
    if not nets:
        raise BuildError(f"RIPEstat {asn} 未返回任何前缀")
    return nets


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

    print("拉取 Google FCM 规则集（ACL4SSR）")
    goog_v4, goog_v6 = split_family(parse_rule_list(fetch(GOOG_RULE_URL), "GoogleFCM.list"))

    print("拉取 Apple 前缀（RIPEstat）")
    apple_all: list[ipaddress._BaseNetwork] = []
    for asn in APPLE_ASNS:
        apple_all.extend(parse_ripe_asn(asn))
    apple_v4, apple_v6 = split_family(apple_all)

    print("拉取 Microsoft 前缀（RIPEstat）")
    ms_all: list[ipaddress._BaseNetwork] = []
    for asn in MICROSOFT_ASNS:
        ms_all.extend(parse_ripe_asn(asn))
    ms_v4, ms_v6 = split_family(ms_all)

    groups = {
        "cn-v4": cn_v4,
        "cn-v6": cn_v6,
        "google-v4": goog_v4,
        "apple-v4": apple_v4,
        "apple-v6": apple_v6,
        "microsoft-v4": ms_v4,
        "microsoft-v6": ms_v6,
    }
    normalized = {name: normalize(nets) for name, nets in groups.items()}
    for name, nets in normalized.items():
        print(f"  {name}: {len(nets)}")
        check_min(name, nets)

    bypass_v4 = normalize(cn_v4 + goog_v4 + apple_v4 + ms_v4)
    bypass_v6 = normalize(cn_v6 + apple_v6 + ms_v6)
    print(f"  bypass-v4: {len(bypass_v4)}")
    print(f"  bypass-v6: {len(bypass_v6)}")

    outputs = {f"{name}.txt": render(nets) for name, nets in normalized.items()}
    outputs["bypass-v4.txt"] = render(bypass_v4)
    outputs["bypass-v6.txt"] = render(bypass_v6)

    DATA_DIR.mkdir(parents=True, exist_ok=True)

    removed = False
    obsolete = DATA_DIR / "google-v6.txt"
    if obsolete.exists():
        obsolete.unlink()
        removed = True
        print("  删除 google-v6.txt（该规则集不含 IPv6）")

    changed = [
        name
        for name, content in outputs.items()
        if not (DATA_DIR / name).exists()
        or (DATA_DIR / name).read_text(encoding="utf-8") != content
    ]

    if not changed and not removed:
        print("IP 列表无变化，不写文件。")
        return 0

    for name in changed:
        target = DATA_DIR / name
        tmp = target.with_suffix(target.suffix + ".tmp")
        tmp.write_text(outputs[name], encoding="utf-8")
        os.replace(tmp, target)
        print(f"  写入 {name}（{outputs[name].count(chr(10))} 条）")

    meta = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sources": {
            "cn": {"files": [CN_URL_V4, CN_URL_V6]},
            "google": {"file": GOOG_RULE_URL},
            "apple": {"asn": list(APPLE_ASNS), "api": "https://stat.ripe.net/data/announced-prefixes"},
            "microsoft": {"asn": list(MICROSOFT_ASNS), "api": "https://stat.ripe.net/data/announced-prefixes"},
        },
        "counts": {name: len(nets) for name, nets in normalized.items()}
        | {"bypass-v4": len(bypass_v4), "bypass-v6": len(bypass_v6)},
        "sha256": {
            name: hashlib.sha256(content.encode("utf-8")).hexdigest()
            for name, content in sorted(outputs.items())
        },
    }
    (DATA_DIR / "meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print("IP 列表已更新。")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BuildError as exc:
        print(f"构建失败：{exc}", file=sys.stderr)
        sys.exit(1)
