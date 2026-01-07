#!/usr/bin/env python3
"""APK 恶意内容检测器 - 消融实验: 仅文本分析

本脚本假设已有 OCR 提取的文本，仅进行规则判断分析。
用于对比实验，评估文本分析规则的有效性。

输入: 预先提取的文本文件或 JSON
输出: 仅基于规则的判定结果
"""

import os
import re
import json
from datetime import datetime
from collections import defaultdict

# ==================== 配置 ====================
# 输入文件: OCR 提取结果 (来自 ocr_only 脚本输出)
INPUT_FILE = os.environ.get("OCR_ONLY_INPUT_FILE", "./ablation_ocr_only_results.json")
OUTPUT_FILE = os.environ.get("TEXT_ONLY_OUTPUT_FILE", "./ablation_text_only_results.json")

# 常见 TLD
URL_TLDS = [
    "com",
    "net",
    "org",
    "cn",
    "cc",
    "tv",
    "io",
    "app",
    "live",
    "club",
    "xyz",
    "top",
    "site",
    "fun",
    "la",
    "ms",
    "bet",
    "ag",
    "sb",
    "lv",
    "gd",
    "tw",
    "ceo",
    "vg",
    "tt",
    "fm",
    "pro",
    "info",
    "biz",
    "ws",
    "mobi",
    "ai",
    "so",
]

# 白名单
URL_WHITELIST = [
    "suning.com",
    "jd.com",
    "taobao.com",
    "tmall.com",
    "alibaba.com",
    "amazon.com",
    "pinduoduo.com",
    "vip.com",
    "dangdang.com",
    "gome.com",
    "meituan.com",
    "tb.cn",
    "qq.com",
    "weixin.com",
    "wechat.com",
    "weibo.com",
    "alipay.com",
    "tencent.com",
    "baidu.com",
    "sina.com",
    "sohu.com",
    "netease.com",
    "163.com",
    "126.com",
    "bilibili.com",
    "youku.com",
    "iqiyi.com",
    "douyin.com",
    "kuaishou.com",
    "music.163.com",
    "kugou.com",
    "kuwo.com",
    "qqmusic.com",
    "apple.com",
    "microsoft.com",
    "google.com",
    "facebook.com",
    "huawei.com",
    "xiaomi.com",
    "oppo.com",
    "vivo.com",
    "meizu.com",
    "lenovo.com",
    "icbc.com",
    "ccb.com",
    "abc.com",
    "boc.com",
    "cmbchina.com",
    "egsea.com",
    "zhihu.com",
    "csdn.net",
    "jianshu.com",
    "github.com",
    "gitee.com",
    "ctrip.com",
    "qunar.com",
    "dianping.com",
    "eleme.com",
    "peachgun.com",
]

# 敏感关键词
SENSITIVE_KEYWORDS = {
    "gambling": [
        "澳门",
        "葡京",
        "新葡京",
        "银河",
        "新濠",
        "永利",
        "威尼斯",
        "威尼斯人",
        "金沙",
        "美高梅",
        "巴黎人",
        "濠天地",
        "娱乐城",
        "娱乐场",
        "博彩",
        "菠菜",
        "棋牌",
        "彩票",
        "投注",
        "百家乐",
        "德州",
        "牛牛",
        "炸金花",
        "时时彩",
        "六合彩",
        "开元",
        "太阳城",
        "皇冠",
        "星际",
        "macau",
        "lisboa",
        "galaxy",
        "wynn",
        "venetian",
        "casino",
        "gambling",
        "poker",
    ],
    "adult": [
        "约炮",
        "一夜情",
        "18禁",
        "色情",
        "sex",
        "激情",
        "寂寞",
        "私密",
        "秀场",
        "陪玩",
        "午夜",
        "深夜",
        "诱惑",
    ],
    "fraud": [
        "高额返利",
        "日赚",
        "躺赚",
        "稳赚",
        "包赢",
        "刷单",
        "首存",
        "返水",
        "彩金",
        "充值返",
    ],
}


# ==================== URL 提取 ====================

def is_whitelisted_url(url: str) -> bool:
    if not url:
        return False
    url_lower = url.lower()
    for whitelisted in URL_WHITELIST:
        if url_lower == whitelisted or url_lower.endswith("." + whitelisted):
            return True
    return False


def is_valid_url(url: str) -> bool:
    if not url:
        return False

    parts = url.split(".")
    if len(parts) != 2:
        return False

    prefix, _tld = parts

    if len(prefix) < 3:
        return False

    if len(set(prefix.lower())) <= 2 and len(prefix) >= 3:
        if not prefix.isdigit():
            return False

    if prefix.isdigit() and len(prefix) <= 3:
        return False

    known_ocr_garbage = [
        "eea",
        "aee",
        "eee",
        "ooo",
        "iii",
        "thetra",
        "thetrame",
        "welco",
        "welcom",
        "insvip",
        "svip",
        "iphon",
        "iphone",
        "eeaee",
    ]
    if prefix.lower() in known_ocr_garbage:
        return False

    garbage_patterns = [
        r"^[aeio]+$",
        r"^[bcdfg]+$",
        r"^(.)\1{2,}",
        r"^the[a-z]{2,4}$",
        r"^[a-z]{1,2}\d{1,2}$",
        r"^\d{1,2}[a-z]{1,2}$",
    ]
    for pattern in garbage_patterns:
        if re.match(pattern, prefix.lower()):
            return False

    return True


def extract_urls(text: str):
    if not text:
        return []

    urls = set()
    tld_pattern = "|".join(URL_TLDS)

    for m in re.finditer(rf"([a-zA-Z0-9][-a-zA-Z0-9]*\.(?:{tld_pattern}))\b", text, re.I):
        url = m.group(1).lower()
        if is_valid_url(url):
            urls.add(url)

    for m in re.finditer(rf"(\d+\.(?:{tld_pattern}))\b", text, re.I):
        url = m.group(1).lower()
        if is_valid_url(url):
            urls.add(url)

    words = re.findall(r"[a-zA-Z0-9]+", text)
    for w in words:
        wl = w.lower()
        for tld in URL_TLDS:
            if wl.endswith(tld) and len(wl) > len(tld):
                prefix = wl[: -len(tld)]
                url = f"{prefix}.{tld}"
                if prefix.isdigit() and len(prefix) >= 2:
                    if is_valid_url(url):
                        urls.add(url)
                elif len(prefix) >= 3 and prefix.isalnum():
                    if is_valid_url(url):
                        urls.add(url)

    return list(urls)


def detect_sensitive_keywords(text: str):
    if not text:
        return {}

    text_lower = text.lower()
    found = {}

    for category, keywords in SENSITIVE_KEYWORDS.items():
        matched = [kw for kw in keywords if kw.lower() in text_lower]
        if matched:
            found[category] = matched

    return found


# ==================== 文本分析 ====================

def analyze_text(text: str, source: str = "all"):
    analysis = {
        "source": source,
        "text_length": len(text) if text else 0,
        "urls": [],
        "suspicious_urls": [],
        "whitelisted_urls": [],
        "sensitive_keywords": {},
        "risk_score": 0,
        "reasons": [],
        "verdict": "BENIGN",
        "confidence": "HIGH",
    }

    if not text:
        return analysis

    if source in ["icon", "all"]:
        urls = extract_urls(text)
        analysis["urls"] = urls

        suspicious_urls = [url for url in urls if not is_whitelisted_url(url)]
        whitelisted_urls = [url for url in urls if is_whitelisted_url(url)]

        analysis["suspicious_urls"] = suspicious_urls
        analysis["whitelisted_urls"] = whitelisted_urls

    keywords = detect_sensitive_keywords(text)
    analysis["sensitive_keywords"] = keywords

    risk_score = 0
    reasons = []

    if analysis.get("suspicious_urls"):
        risk_score += 50
        reasons.append(f"可疑URL: {', '.join(analysis['suspicious_urls'][:5])}")

    if "gambling" in keywords:
        risk_score += 40
        reasons.append(f"赌博关键词: {', '.join(keywords['gambling'][:5])}")

    if "adult" in keywords:
        risk_score += 30
        reasons.append(f"成人关键词: {', '.join(keywords['adult'][:5])}")

    if "fraud" in keywords:
        risk_score += 35
        reasons.append(f"欺诈关键词: {', '.join(keywords['fraud'][:5])}")

    analysis["risk_score"] = risk_score
    analysis["reasons"] = reasons

    if risk_score >= 50:
        analysis["verdict"] = "MALICIOUS"
        analysis["confidence"] = "HIGH" if risk_score >= 70 else "MEDIUM"
    elif risk_score >= 30:
        analysis["verdict"] = "SUSPICIOUS"
        analysis["confidence"] = "MEDIUM"
    elif risk_score > 0:
        analysis["verdict"] = "REVIEW_NEEDED"
        analysis["confidence"] = "LOW"

    return analysis


def analyze_apk_text(ocr_result: dict):
    apk_name = ocr_result.get("apk_name", "unknown")
    print(f"\n{'=' * 60}")
    print(f"📝 分析: {apk_name}")
    print("=" * 60)

    result = {
        "apk_name": apk_name,
        "timestamp": datetime.now().isoformat(),
        "icon_analysis": None,
        "res_analysis": None,
        "combined_analysis": None,
    }

    icon_text = (ocr_result.get("icon_paddle_text", "") + " " + ocr_result.get("icon_deepseek_text", "")).strip()

    if icon_text:
        print(f"  [1] 分析图标文本 ({len(icon_text)} 字符)...")
        icon_analysis = analyze_text(icon_text, source="icon")
        result["icon_analysis"] = icon_analysis

        if icon_analysis["urls"]:
            print(f"      URL: {icon_analysis['urls']}")
        if icon_analysis["sensitive_keywords"]:
            print(f"      敏感词: {icon_analysis['sensitive_keywords']}")
    else:
        print("  [1] 无图标文本")

    res_texts = ocr_result.get("res_texts", [])
    if res_texts:
        all_res_text = " ".join([r.get("text", "") for r in res_texts])
        print(f"  [2] 分析 res 文本 ({len(all_res_text)} 字符, {len(res_texts)} 个文本块)...")

        res_analysis = {
            "source": "res",
            "text_length": len(all_res_text),
            "text_blocks": len(res_texts),
            "sensitive_keywords": detect_sensitive_keywords(all_res_text),
            "risk_score": 0,
            "reasons": [],
        }

        if res_analysis["sensitive_keywords"]:
            if "gambling" in res_analysis["sensitive_keywords"]:
                res_analysis["risk_score"] += 40
            if "adult" in res_analysis["sensitive_keywords"]:
                res_analysis["risk_score"] += 30
            if "fraud" in res_analysis["sensitive_keywords"]:
                res_analysis["risk_score"] += 35
            print(f"      敏感词: {res_analysis['sensitive_keywords']}")

        result["res_analysis"] = res_analysis
    else:
        print("  [2] 无 res 文本")

    print("  [3] 综合判定...")

    total_risk = 0
    all_reasons = []
    all_urls = []
    all_keywords = {}

    if result.get("icon_analysis"):
        total_risk += result["icon_analysis"].get("risk_score", 0)
        all_reasons.extend(result["icon_analysis"].get("reasons", []))
        all_urls.extend(result["icon_analysis"].get("urls", []))
        for cat, kws in result["icon_analysis"].get("sensitive_keywords", {}).items():
            all_keywords.setdefault(cat, []).extend(kws)

    if result.get("res_analysis"):
        total_risk += result["res_analysis"].get("risk_score", 0)
        for cat, kws in result["res_analysis"].get("sensitive_keywords", {}).items():
            all_keywords.setdefault(cat, []).extend(kws)

    combined = {
        "risk_score": total_risk,
        "reasons": all_reasons,
        "urls": list(set(all_urls)),
        "sensitive_keywords": {k: list(set(v)) for k, v in all_keywords.items()},
    }

    if total_risk >= 50:
        combined["verdict"] = "MALICIOUS"
        combined["confidence"] = "HIGH" if total_risk >= 70 else "MEDIUM"
    elif total_risk >= 30:
        combined["verdict"] = "SUSPICIOUS"
        combined["confidence"] = "MEDIUM"
    elif total_risk > 0:
        combined["verdict"] = "REVIEW_NEEDED"
        combined["confidence"] = "LOW"
    else:
        combined["verdict"] = "BENIGN"
        combined["confidence"] = "HIGH"

    result["combined_analysis"] = combined

    emoji = {"MALICIOUS": "🚨", "SUSPICIOUS": "⚠️", "REVIEW_NEEDED": "🔍", "BENIGN": "✅"}.get(combined["verdict"], "❓")
    print(f"\n  {emoji} 判定: {combined['verdict']} ({combined['confidence']})")
    print(f"     风险分数: {combined['risk_score']}")
    if combined["reasons"]:
        for reason in combined["reasons"]:
            print(f"     - {reason}")

    return result


def run_text_only_ablation():
    print("=" * 70)
    print("🔬 消融实验: 仅文本分析")
    print("=" * 70)

    if not os.path.exists(INPUT_FILE):
        print(f"\n❌ 输入文件不存在: {INPUT_FILE}")
        print("请先运行 apk_detector_ocr_only.py 生成 OCR 结果")
        return []

    print(f"\n加载 OCR 结果: {INPUT_FILE}")
    with open(INPUT_FILE, "r", encoding="utf-8") as f:
        ocr_results = json.load(f)

    print(f"共 {len(ocr_results)} 个 APK\n")

    results = []

    for i, ocr_result in enumerate(ocr_results, 1):
        print(f"\n[{i}/{len(ocr_results)}]", end="")

        try:
            result = analyze_apk_text(ocr_result)
            results.append(result)
        except KeyboardInterrupt:
            print("\n\n⚠️ 用户中断!")
            break
        except Exception as e:
            print(f" ❌ 错误: {e}")
            results.append({"apk_name": ocr_result.get("apk_name", "unknown"), "error": str(e)})

    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=2)

    print("\n" + "=" * 70)
    print("📊 文本分析完成!")
    print("=" * 70)

    verdicts = defaultdict(int)
    for r in results:
        combined = r.get("combined_analysis")
        v = combined.get("verdict", "ERROR") if combined else "ERROR"
        verdicts[v] += 1

    print("\n📈 判定结果统计:")
    for v in ["MALICIOUS", "SUSPICIOUS", "REVIEW_NEEDED", "BENIGN", "ERROR"]:
        if v in verdicts:
            count = verdicts[v]
            pct = count / len(results) * 100 if results else 0
            emoji = {"MALICIOUS": "🚨", "SUSPICIOUS": "⚠️", "REVIEW_NEEDED": "🔍", "BENIGN": "✅", "ERROR": "❌"}.get(v, "❓")
            bar = "█" * int(pct / 5) if results else ""
            print(f"  {emoji} {v:15} {count:3} ({pct:5.1f}%) {bar}")

    print(f"\n结果已保存到: {OUTPUT_FILE}")

    return results


def analyze_raw_text(text: str):
    """直接分析原始文本 (用于测试)"""
    return analyze_text(text, source="all")


if __name__ == "__main__":
    run_text_only_ablation()
