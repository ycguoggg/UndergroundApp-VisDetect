#!/usr/bin/env python3
"""APK 恶意内容检测器 - 基于 OCR + LLM

检测流程：
1. 解压 APK，提取图标和 res 目录图片
2. PaddleOCR 识别图标中的短链接
3. 若无结果，DeepSeek-OCR 识别图标
4. 若仍无结果，分析 res 目录中最大的图片
5. 规则分析或可选 LLM 分析
"""

import os
import sys
import re
import json
import zipfile
import shutil
import tempfile
from pathlib import Path
from datetime import datetime
from collections import defaultdict

import warnings

warnings.filterwarnings("ignore")

# 环境设置（避免强制覆盖用户环境）
os.environ.setdefault("no_proxy", "*")
os.environ.setdefault("NO_PROXY", "*")
os.environ.setdefault("HF_ENDPOINT", "https://hf-mirror.com")
os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")

from .config import (
    APK_FOLDER,
    OUTPUT_FILE,
    MAX_RES_IMAGES,
    MIN_IMAGE_SIZE,
    URL_TLDS,
    SENSITIVE_KEYWORDS,
    RISK_SCORES,
    OCR_GARBAGE_PATTERNS,
    OCR_GARBAGE_REGEX,
    ICON_KEYWORDS,
    is_whitelisted,
    get_verdict,
)


# ==================== PaddleOCR 初始化 ====================
_paddle_ocr = None


def get_paddle_ocr():
    """获取 PaddleOCR 实例（单例）"""
    global _paddle_ocr
    if _paddle_ocr is None:
        from paddleocr import PaddleOCR

        try:
            import paddle

            paddle.set_device("gpu")
            print("正在初始化 PaddleOCR (GPU)...")
            _paddle_ocr = PaddleOCR(lang="ch", device="gpu")
        except Exception:
            print("正在初始化 PaddleOCR (CPU)...")
            _paddle_ocr = PaddleOCR(lang="ch")

        print("PaddleOCR 初始化完成!")
    return _paddle_ocr


def paddle_ocr_extract(image_path: str) -> str:
    """使用 PaddleOCR 提取文本"""
    try:
        ocr = get_paddle_ocr()
        result = ocr.predict(image_path)

        if not result:
            return ""

        texts = []
        for res in result:
            if hasattr(res, "rec_texts"):
                texts.extend(res.rec_texts)
            elif isinstance(res, dict) and "rec_texts" in res:
                texts.extend(res.get("rec_texts", []))
            elif isinstance(res, list):
                for item in res:
                    if isinstance(item, dict) and "text" in item:
                        texts.append(item["text"])
                    elif isinstance(item, (list, tuple)) and len(item) >= 2:
                        if isinstance(item[1], (list, tuple)):
                            texts.append(str(item[1][0]))
                        else:
                            texts.append(str(item[1]))

        return " ".join(texts)
    except Exception:
        return ""


# ==================== DeepSeek-OCR ====================
_deepseek_model = None
_deepseek_tokenizer = None


def get_deepseek_ocr():
    """获取 DeepSeek-OCR 模型（单例）"""
    global _deepseek_model, _deepseek_tokenizer

    if _deepseek_model is None:
        import torch
        from transformers import AutoModel, AutoTokenizer

        model_id = "Jalea96/DeepSeek-OCR-bnb-4bit-NF4"
        print("正在加载 DeepSeek-OCR...")

        _deepseek_tokenizer = AutoTokenizer.from_pretrained(model_id, trust_remote_code=True)
        _deepseek_model = AutoModel.from_pretrained(
            model_id,
            _attn_implementation="eager",
            trust_remote_code=True,
            use_safetensors=True,
            device_map="auto",
            torch_dtype=torch.bfloat16,
        )
        _deepseek_model = _deepseek_model.eval()
        print("DeepSeek-OCR 加载完成!")

    return _deepseek_model, _deepseek_tokenizer


def deepseek_ocr_extract(image_path: str) -> str:
    """使用 DeepSeek-OCR 提取文本"""
    import io
    import torch

    model, tokenizer = get_deepseek_ocr()
    prompt = "<image>\nFree OCR."

    old_stdout = sys.stdout
    old_stderr = sys.stderr
    sys.stdout = io.StringIO()
    sys.stderr = io.StringIO()

    try:
        model.infer(
            tokenizer,
            prompt=prompt,
            image_file=image_path,
            output_path=os.path.dirname(image_path) or ".",
            base_size=640,
            image_size=512,
            crop_mode=False,
            save_results=False,
            test_compress=False,
        )
        captured = sys.stdout.getvalue()
    except Exception:
        captured = ""
    finally:
        sys.stdout = old_stdout
        sys.stderr = old_stderr
        if torch.cuda.is_available():
            torch.cuda.empty_cache()

    return extract_deepseek_result(captured)


def extract_deepseek_result(output: str) -> str:
    """从 DeepSeek 输出中提取文本"""
    if not output:
        return ""

    lines = output.strip().split("\n")
    result_lines = []
    capture = False
    found_no_patches = False

    for line in lines:
        if "NO PATCHES" in line:
            found_no_patches = True
            continue
        if found_no_patches and line.strip() == "=====================":
            if not capture:
                capture = True
                continue
            break
        if capture:
            stripped = line.strip()
            if any(stripped.startswith(x) for x in ["The attention", "image:", "tokens:"]):
                break
            if "===========" in line:
                break
            if stripped:
                result_lines.append(stripped)

    return " ".join(result_lines)


# ==================== URL 提取 ====================

def is_valid_url(url: str) -> bool:
    """验证URL是否有效，过滤OCR误识别"""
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

    if prefix.lower() in OCR_GARBAGE_PATTERNS:
        return False

    for pattern in OCR_GARBAGE_REGEX:
        if re.match(pattern, prefix.lower()):
            return False

    return True


def extract_urls(text: str):
    """从文本中提取 URL"""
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
    """检测敏感关键词"""
    if not text:
        return {}

    text_lower = text.lower()
    found = {}

    for category, keywords in SENSITIVE_KEYWORDS.items():
        matched = [kw for kw in keywords if kw.lower() in text_lower]
        if matched:
            found[category] = matched

    return found


# ==================== APK 处理 ====================

def extract_apk(apk_path: str, extract_dir: str) -> bool:
    """解压 APK 文件"""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            zf.extractall(extract_dir)
        return True
    except Exception as e:
        print(f"  ⚠️ 解压失败: {e}")
        return False


def find_app_icon(extract_dir: str):
    """查找应用图标"""
    icon_candidates = []
    extract_path = Path(extract_dir)

    for pattern in ["res/mipmap*", "res/drawable*"]:
        for folder in extract_path.glob(pattern):
            if folder.is_dir():
                for img in folder.glob("*.png"):
                    if any(x in img.name.lower() for x in ICON_KEYWORDS):
                        size = img.stat().st_size
                        icon_candidates.append((img, size))

    if icon_candidates:
        icon_candidates.sort(key=lambda x: x[1], reverse=True)
        return str(icon_candidates[0][0])

    return None


def find_res_images(extract_dir: str, max_count: int = 100, min_size: int = 5 * 1024):
    """查找 res 目录下的图片，按大小排序"""
    images = []
    extract_path = Path(extract_dir)

    for pattern in [
        "res/**/*.png",
        "res/**/*.jpg",
        "res/**/*.webp",
        "assets/**/*.png",
        "assets/**/*.jpg",
    ]:
        for img in extract_path.glob(pattern):
            if img.is_file():
                size = img.stat().st_size
                if size >= min_size:
                    images.append((str(img), size))

    images.sort(key=lambda x: x[1], reverse=True)
    return [img[0] for img in images[:max_count]]


# ==================== 分析 ====================

def analyze_with_llm(all_text: str, urls, keywords, use_llm: bool = False):
    """分析提取的内容（规则分析 + 可选 LLM）"""

    suspicious_urls = [url for url in urls if not is_whitelisted(url)]
    whitelisted_urls = [url for url in urls if is_whitelisted(url)]

    analysis = {
        "has_urls": len(urls) > 0,
        "urls": urls,
        "suspicious_urls": suspicious_urls,
        "whitelisted_urls": whitelisted_urls,
        "sensitive_keywords": keywords,
        "text_sample": all_text[:500] if all_text else "",
    }

    if use_llm:
        try:
            from .llm_analyzer import LLMAnalyzer

            analyzer = LLMAnalyzer()
            llm_result = analyzer.analyze(all_text, urls, keywords)
            analysis.update(llm_result)
        except Exception as e:
            print(f"  ⚠️ LLM分析失败，使用规则分析: {e}")

    risk_score = 0
    reasons = []

    if suspicious_urls:
        risk_score += RISK_SCORES["suspicious_url"]
        reasons.append(f"检测到 {len(suspicious_urls)} 个可疑URL: {', '.join(suspicious_urls[:5])}")
    elif whitelisted_urls:
        reasons.append(f"(白名单URL: {', '.join(whitelisted_urls[:3])})")

    if "gambling" in keywords:
        risk_score += RISK_SCORES["gambling"]
        reasons.append(f"赌博关键词: {', '.join(keywords['gambling'][:5])}")

    if "adult" in keywords:
        risk_score += RISK_SCORES["adult"]
        reasons.append(f"成人关键词: {', '.join(keywords['adult'][:5])}")

    if "fraud" in keywords:
        risk_score += RISK_SCORES["fraud"]
        reasons.append(f"欺诈关键词: {', '.join(keywords['fraud'][:5])}")

    verdict, confidence = get_verdict(risk_score)

    analysis["verdict"] = verdict
    analysis["confidence"] = confidence
    analysis["risk_score"] = risk_score
    analysis["reasons"] = reasons

    return analysis


# ==================== 主检测函数 ====================

def detect_apk(apk_path: str, use_llm: bool = False):
    """检测单个 APK"""
    apk_name = os.path.basename(apk_path)
    print(f"\n{'=' * 60}")
    print(f"📦 检测: {apk_name}")
    print("=" * 60)

    result = {
        "apk_name": apk_name,
        "timestamp": datetime.now().isoformat(),
        "icon_text": "",
        "res_text": "",
        "urls": [],
        "keywords": {},
        "detection_stage": "",
        "analysis": None,
    }

    temp_dir = tempfile.mkdtemp(prefix="apk_")

    try:
        print("  [1] 解压 APK...")
        if not extract_apk(apk_path, temp_dir):
            result["error"] = "解压失败"
            return result

        print("  [2] 查找应用图标...")
        icon_path = find_app_icon(temp_dir)

        all_text = ""
        all_urls = []

        if icon_path:
            print(f"      找到图标: {os.path.basename(icon_path)}")

            print("  [3] PaddleOCR 识别图标...")
            paddle_text = paddle_ocr_extract(icon_path)
            if paddle_text:
                print(f"      → {paddle_text[:80]}")
                all_text += paddle_text + " "

                urls = extract_urls(paddle_text)
                if urls:
                    all_urls.extend(urls)
                    print(f"      ⚡ 发现 URL: {urls}")
                    result["detection_stage"] = "PADDLE_ICON"

            if not all_urls:
                print("  [4] DeepSeek-OCR 识别图标...")
                deepseek_text = deepseek_ocr_extract(icon_path)
                if deepseek_text:
                    print(f"      → {deepseek_text[:80]}")
                    all_text += deepseek_text + " "

                    urls = extract_urls(deepseek_text)
                    if urls:
                        all_urls.extend(urls)
                        print(f"      ⚡ 发现 URL: {urls}")
                        result["detection_stage"] = "DEEPSEEK_ICON"
        else:
            print("      ⚠️ 未找到应用图标")

        result["icon_text"] = all_text.strip()

        print("  [5] 分析 res 目录图片（仅检测敏感关键词）...")
        res_images = find_res_images(temp_dir, max_count=MAX_RES_IMAGES, min_size=MIN_IMAGE_SIZE)

        if res_images:
            print(f"      找到 {len(res_images)} 张图片（>{MIN_IMAGE_SIZE // 1024}KB），从大到小分析...")

            res_text = ""
            analyzed_count = 0
            found_keywords = False

            for img_path in res_images:
                img_name = os.path.basename(img_path)
                img_size = os.path.getsize(img_path) // 1024

                text = paddle_ocr_extract(img_path)
                if text:
                    res_text += text + " "

                    kws = detect_sensitive_keywords(text)
                    if kws:
                        found_keywords = True
                        print(f"      📷 {img_name} ({img_size}KB): 发现敏感词 {kws}")
                        result["detection_stage"] = f"RES_IMAGE_{img_name}"

                analyzed_count += 1
                if analyzed_count % 20 == 0:
                    print(f"      ... 已分析 {analyzed_count}/{len(res_images)} 张")

            result["res_text"] = res_text.strip()
            all_text += res_text

            if not found_keywords:
                print(f"      ✅ 已分析 {analyzed_count} 张图片，未发现敏感关键词")
        else:
            print("      ⚠️ 未找到足够大的图片")

        all_urls = list(set(all_urls))
        all_keywords = detect_sensitive_keywords(all_text)

        result["urls"] = all_urls
        result["keywords"] = all_keywords

        print("  [6] 综合分析...")
        analysis = analyze_with_llm(all_text, all_urls, all_keywords, use_llm=use_llm)
        result["analysis"] = analysis

        emoji = {"MALICIOUS": "🚨", "SUSPICIOUS": "⚠️", "REVIEW_NEEDED": "🔍", "BENIGN": "✅"}.get(
            analysis.get("verdict", ""),
            "❓",
        )
        print(f"\n  {emoji} 判定: {analysis.get('verdict', 'UNKNOWN')} ({analysis.get('confidence', 'N/A')})")
        print(f"     风险分数: {analysis.get('risk_score', 0)}")
        if analysis.get("reasons"):
            for reason in analysis["reasons"]:
                print(f"     - {reason}")

    except Exception as e:
        result["error"] = str(e)
        print(f"  ❌ 错误: {e}")

    finally:
        try:
            shutil.rmtree(temp_dir)
        except Exception:
            pass

    return result


def detect_all_apks(apk_folder: str = APK_FOLDER, output_file: str = OUTPUT_FILE, use_llm: bool = False):
    """检测目录下所有 APK"""
    print("=" * 70)
    print("🔍 APK 恶意内容检测器")
    print("=" * 70)

    apk_files = [f for f in os.listdir(apk_folder) if f.lower().endswith(".apk")]
    print(f"\n找到 {len(apk_files)} 个 APK 文件\n")

    if not apk_files:
        print("没有找到 APK 文件!")
        return []

    print("初始化 OCR 引擎...")
    get_paddle_ocr()

    results = []

    for i, apk_file in enumerate(apk_files, 1):
        print(f"\n[{i}/{len(apk_files)}]", end="")
        apk_path = os.path.join(apk_folder, apk_file)

        try:
            result = detect_apk(apk_path, use_llm=use_llm)
            results.append(result)
        except KeyboardInterrupt:
            print("\n\n⚠️ 用户中断!")
            break
        except Exception as e:
            print(f" ❌ 错误: {e}")
            results.append({"apk_name": apk_file, "error": str(e)})

    if output_file:
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(results, f, ensure_ascii=False, indent=2)
        print(f"\n结果已保存到: {output_file}")

    print("\n" + "=" * 70)
    print("📊 检测完成!")
    print("=" * 70)

    verdicts = defaultdict(int)
    for r in results:
        analysis = r.get("analysis")
        v = analysis.get("verdict", "ERROR") if analysis else "ERROR"
        verdicts[v] += 1

    print("\n📈 检测结果统计:")
    for v in ["MALICIOUS", "SUSPICIOUS", "REVIEW_NEEDED", "BENIGN", "ERROR"]:
        if v in verdicts:
            count = verdicts[v]
            pct = (count / len(results) * 100) if results else 0
            emoji = {"MALICIOUS": "🚨", "SUSPICIOUS": "⚠️", "REVIEW_NEEDED": "🔍", "BENIGN": "✅", "ERROR": "❌"}.get(
                v,
                "❓",
            )
            bar = "█" * int(pct / 5) if results else ""
            print(f"  {emoji} {v:15} {count:3} ({pct:5.1f}%) {bar}")

    return results


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="APK 恶意内容检测器")
    parser.add_argument("--apk", type=str, help="单个APK文件路径")
    parser.add_argument("--folder", type=str, help="APK文件夹路径")
    parser.add_argument("--output", type=str, default=OUTPUT_FILE, help="输出文件")
    parser.add_argument("--use-llm", action="store_true", help="使用LLM分析")

    args = parser.parse_args()

    if args.apk:
        r = detect_apk(args.apk, use_llm=args.use_llm)
        print(json.dumps(r, ensure_ascii=False, indent=2))
    else:
        folder = args.folder or APK_FOLDER
        detect_all_apks(folder, args.output, use_llm=args.use_llm)
