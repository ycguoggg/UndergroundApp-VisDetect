# UndergroundApp-VisDetect

A visual-based detection system for identifying underground Android applications (gambling, pornography, fraud) using OCR and LLM technologies.

## Overview

This project provides an end-to-end pipeline for detecting underground mobile applications, consisting of two main modules:

1. **Collection Module**: Automated discovery of suspicious domains and APK file downloading
2. **Detection Module**: OCR and LLM-based malicious content detection in APK files

## Project Structure

```
UndergroundApp-VisDetect/
├── collection/
│   ├── domain_scan/
│   │   ├── ksubdomain/
│   │   ├── auto.py
│   │   ├── content_filter.py
│   │   ├── domain_filter.py
│   │   ├── simhash.py
│   │   ├── sort.py
│   │   ├── trace_new_urls.py
│   │   └── trace_new_urls_multithread.py
│   ├── mydownloader/
│   │   ├── _utils/
│   │   ├── config/
│   │   ├── core/
│   │   ├── js/
│   │   └── main.py
│   └── batch_nslookup.py
├── detection/
│   ├── apk_detector.py
│   ├── apk_detector_ocr_only.py
│   ├── apk_detector_text_only.py
│   ├── config.py
│   └── llm_analyzer.py
├── samples/
│   ├── apks/
│   └── icons/
├── requirements.txt
└── LICENSE
```

## Detection Module

The detection module analyzes APK files to identify underground applications through visual content analysis.

### Detection Pipeline

1. **APK Extraction**: Extract app icon and resource images from the APK
2. **PaddleOCR Recognition**: Recognize text and short URLs from the app icon
3. **DeepSeek-OCR Recognition**: If PaddleOCR yields no results, apply vision-language model for enhanced recognition
4. **Resource Image Analysis**: Analyze large images in the `res` directory for sensitive keywords
5. **Rule-based + LLM Analysis**: Comprehensive verdict based on extracted URLs and keywords

### Usage

```bash
# Detect a single APK
python -m detection.apk_detector --apk /path/to/app.apk

# Detect all APKs in a directory
python -m detection.apk_detector --folder /path/to/apk_folder --output results.json

# Enable LLM analysis (requires API key)
python -m detection.apk_detector --folder /path/to/apk_folder --use-llm
```

### LLM Configuration (Optional)

Supports Gemini and OpenAI for semantic analysis:

```bash
# Gemini
export GEMINI_API_KEY="your-api-key"

# OpenAI
export OPENAI_API_KEY="your-api-key"
```

## Collection Module

The collection module comprises a suite of tools for the automated discovery, verification, and acquisition of underground applications.

### 1. Domain Scanning Pipeline

Automated discovery of suspicious underground websites starting from subdomain enumeration:

```bash
python collection/domain_scan/auto.py --domain com --prefix prefix_dict/a000.txt
```

**Pipeline Stages**:

1. **ksubdomain**: High-speed subdomain enumeration (Go implementation, up to 1.6M packets/s on Linux)
2. **domain_filter**: Async batch HTTP requests to filter invalid domains
3. **content_filter**: Aho-Corasick algorithm for sensitive keyword matching
4. **simhash**: Text similarity computation for deduplication
5. **sort**: Result grouping and sorting

### 2. URL Redirect Tracing

Trace redirects to find the final landing pages of suspicious domains (often used by underground apps to evade detection):

```bash
# Multi-threaded tracer (Recommended)
python collection/domain_scan/trace_new_urls_multithread.py
```

**Features**:
- 100-thread concurrency
- Follows up to 10 redirects
- Handles SSL errors (common in underground sites)
- Safe content size limits

### 3. Batch DNS Verification

Verify the liveliness of domains using batch DNS queries (wraps `dig` command):

```bash
python collection/batch_nslookup.py
```

### 4. APK Auto Downloader

Automated APK downloading using Playwright browser automation with anti-detection:

```bash
python -m collection.mydownloader.main
```

**Features**:

- Mobile device emulation (Pixel 5)
- Automatic download button detection via OCR
- QR code recognition and parsing
- Screenshot capture
- Anti-detection (stealth.min.js)

**Configuration** (via environment variables):


| Variable                   | Description            | Default                      |
| -------------------------- | ---------------------- | ---------------------------- |
| `DOWNLOAD_TOP_DOMAIN`      | Top-level domain       | `com`                        |
| `DOWNLOAD_DOMAINS_ROOT`    | Domain list file       | `./input/domains.txt`        |
| `DOWNLOAD_SCREENSHOT_ROOT` | Screenshot directory   | `./output/screenshots`       |
| `DOWNLOAD_APK_ROOT`        | APK download directory | `./output/apks/{TOP_DOMAIN}` |

## Installation

### Python Dependencies

```bash
pip install -r requirements.txt
```

### Key Dependencies

**Detection Module**:

- `paddlepaddle` + `paddleocr`: OCR text recognition
- `transformers` + `torch`: DeepSeek-OCR vision-language model
- `google-generativeai` / `openai`: LLM semantic analysis
- `Pillow` + `opencv-python`: Image processing

**Collection Module**:

- `playwright`: Browser automation
- `aiohttp`: Async HTTP requests
- `jieba`: Chinese word segmentation (for SimHash)
- `pyzbar`: QR code recognition
- `ahocorasick`: Efficient keyword matching

### Playwright Browser Installation

```bash
playwright install chromium
```

### ksubdomain Compilation (Optional)

```bash
cd collection/domain_scan/ksubdomain/cmd
go build -o ksubdomain
```

Requires `libpcap-dev` on Linux or `WinPcap` on Windows.

## Samples

The `samples/` directory contains example data for testing:

- `samples/apks/`: Sample underground APK files for detection testing
- `samples/icons/`: Extracted app icons showing typical underground app visual patterns

## Output Example

```json
{
  "apk_name": "example.apk",
  "timestamp": "2025-01-07T12:00:00",
  "icon_text": "xxx.bet Download Now",
  "urls": ["xxx.bet"],
  "keywords": {
    "gambling": ["casino", "betting"]
  },
  "detection_stage": "PADDLE_ICON",
  "analysis": {
    "reasons": [
      "Detected 1 suspicious URL: xxx.bet",
      "Gambling keywords: casino, betting"
    ]
  }
}
```

## License

MIT License

## Disclaimer

- This tool is intended for security research and academic purposes only
- Do not use for illegal purposes
- Detection results are for reference only; manual review is recommended
