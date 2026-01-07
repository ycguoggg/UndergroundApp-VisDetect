#!/usr/bin/env python3
"""APK 恶意内容检测器 - 消融实验: 仅 OCR

本脚本仅使用 OCR 提取文本，不进行规则判断。
用于对比实验，评估 OCR 提取能力。
"""

import os
import sys
import json
import zipfile
import shutil
import tempfile
from pathlib import Path
from datetime import datetime

import warnings

warnings.filterwarnings("ignore")

# 环境设置（避免强制覆盖用户环境）
os.environ.setdefault("no_proxy", "*")
os.environ.setdefault("NO_PROXY", "*")
os.environ.setdefault("HF_ENDPOINT", "https://hf-mirror.com")
os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")

# ==================== 配置 ====================
APK_FOLDER = os.environ.get("APK_FOLDER", "./apks")
OUTPUT_FILE = os.environ.get("OCR_ONLY_OUTPUT_FILE", "./ablation_ocr_only_results.json")
MAX_RES_IMAGES = 100
MIN_IMAGE_SIZE = 5 * 1024


# ==================== PaddleOCR ====================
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
        if found_no_patches and line.strip() == "=====================" :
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
                    if any(x in img.name.lower() for x in ["ic_launcher", "icon", "logo", "app_icon"]):
                        size = img.stat().st_size
                        icon_candidates.append((img, size))

    if icon_candidates:
        icon_candidates.sort(key=lambda x: x[1], reverse=True)
        return str(icon_candidates[0][0])

    return None


def find_res_images(extract_dir: str, max_count: int = 100, min_size: int = 5 * 1024):
    """查找 res 目录下的图片"""
    images = []
    extract_path = Path(extract_dir)

    for pattern in ["res/**/*.png", "res/**/*.jpg", "res/**/*.webp", "assets/**/*.png", "assets/**/*.jpg"]:
        for img in extract_path.glob(pattern):
            if img.is_file():
                size = img.stat().st_size
                if size >= min_size:
                    images.append((str(img), size))

    images.sort(key=lambda x: x[1], reverse=True)
    return [img[0] for img in images[:max_count]]


# ==================== 主检测函数 ====================

def detect_apk_ocr_only(apk_path: str):
    """消融实验: 仅 OCR 提取，只输出 OCR 识别的原始文本"""
    apk_name = os.path.basename(apk_path)
    print(f"\n{'=' * 60}")
    print(f"📦 OCR 提取: {apk_name}")
    print("=" * 60)

    result = {
        "apk_name": apk_name,
        "timestamp": datetime.now().isoformat(),
        "icon_paddle_text": "",
        "icon_deepseek_text": "",
        "res_texts": [],
        "all_text": "",
    }

    temp_dir = tempfile.mkdtemp(prefix="apk_")

    try:
        print("  [1] 解压 APK...")
        if not extract_apk(apk_path, temp_dir):
            result["error"] = "解压失败"
            return result

        all_text = ""

        print("  [2] 查找应用图标...")
        icon_path = find_app_icon(temp_dir)

        if icon_path:
            print(f"      找到图标: {os.path.basename(icon_path)}")

            print("  [3] PaddleOCR 识别图标...")
            paddle_text = paddle_ocr_extract(icon_path)
            result["icon_paddle_text"] = paddle_text
            if paddle_text:
                print(f"      → {paddle_text[:100]}")
                all_text += paddle_text + " "

            print("  [4] DeepSeek-OCR 识别图标...")
            deepseek_text = deepseek_ocr_extract(icon_path)
            result["icon_deepseek_text"] = deepseek_text
            if deepseek_text:
                print(f"      → {deepseek_text[:100]}")
                all_text += deepseek_text + " "
        else:
            print("      ⚠️ 未找到应用图标")

        print("  [5] 分析 res 目录图片...")
        res_images = find_res_images(temp_dir, max_count=MAX_RES_IMAGES, min_size=MIN_IMAGE_SIZE)

        if res_images:
            print(f"      找到 {len(res_images)} 张图片（>{MIN_IMAGE_SIZE // 1024}KB）")

            res_texts = []
            for i, img_path in enumerate(res_images):
                text = paddle_ocr_extract(img_path)
                if text:
                    res_texts.append({"image": os.path.basename(img_path), "text": text})
                    all_text += text + " "

                if (i + 1) % 20 == 0:
                    print(f"      ... 已处理 {i + 1}/{len(res_images)} 张")

            result["res_texts"] = res_texts
            print(f"      ✅ 完成，共提取 {len(res_texts)} 个有效文本")

        result["all_text"] = all_text.strip()

        word_count = len(all_text.split())
        char_count = len(all_text)
        print(f"\n  📊 统计: {char_count} 字符, {word_count} 词")

    except Exception as e:
        result["error"] = str(e)
        print(f"  ❌ 错误: {e}")

    finally:
        try:
            shutil.rmtree(temp_dir)
        except Exception:
            pass

    return result


def run_ocr_only_ablation(apk_folder: str = APK_FOLDER):
    """运行 OCR-only 消融实验"""
    print("=" * 70)
    print("🔬 消融实验: 仅 OCR 提取")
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
            result = detect_apk_ocr_only(apk_path)
            results.append(result)
        except KeyboardInterrupt:
            print("\n\n⚠️ 用户中断!")
            break
        except Exception as e:
            print(f" ❌ 错误: {e}")
            results.append({"apk_name": apk_file, "error": str(e)})

    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=2)

    print("\n" + "=" * 70)
    print("📊 OCR 提取完成!")
    print("=" * 70)

    total_chars = 0
    total_res_texts = 0

    for r in results:
        total_chars += len(r.get("all_text", ""))
        total_res_texts += len(r.get("res_texts", []))

    print("\n📈 统计:")
    print(f"  - APK 数量: {len(results)}")
    print(f"  - 总字符数: {total_chars}")
    print(f"  - res 有效文本: {total_res_texts}")
    print(f"\n结果已保存到: {OUTPUT_FILE}")

    return results


if __name__ == "__main__":
    run_ocr_only_ablation(APK_FOLDER)
