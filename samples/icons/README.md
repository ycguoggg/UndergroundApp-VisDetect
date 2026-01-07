# Sample Icons

This directory contains sample app icons for testing the detection system.

## Included Samples

| File | Category | Description |
|------|----------|-------------|
| `aomenjinsha.png` | Gambling | Macau casino theme |
| `weinisiren.png` | Gambling | Venice casino theme |
| `bet365.png` | Gambling | Sports betting |
| `kyqp.png` | Gambling | Chess/card games |
| `PG.png` | Gambling | Electronic gaming |

## Testing

```python
from detection import detect_apk
from detection.apk_detector import paddle_ocr_extract, extract_urls

# Test OCR on sample icon
text = paddle_ocr_extract("samples/icons/aomenjinsha.png")
urls = extract_urls(text)
print(f"Extracted URLs: {urls}")
```

## Full Dataset

For access to the complete dataset (1,965 APKs), please contact us with:
- Your institutional affiliation
- Research purpose
- Expected use case
