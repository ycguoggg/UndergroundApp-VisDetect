#!/usr/bin/env python3
"""LLM 分析器 - 使用 Gemini/OpenAI 进行语义分析

功能: 调用大语言模型分析文本内容，判断是否包含敏感信息
支持: Gemini 2.5 Pro / OpenAI GPT
"""

import os
import json
import logging
from typing import Dict, List, Optional

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)


ANALYSIS_PROMPT = """You are a cybersecurity analyst specializing in mobile app content analysis. Analyze the following text extracted from an Android app's icon and resource images.

Extracted Text: {text}

Detected URLs: {urls}

Matched Keywords: {keywords}

Determine if this is a legitimate app or an underground app. Evaluate the text for indicators of the following categories:

1. Legitimate, normal benign app
2. Gambling, such as casino, betting, and lottery
3. Pornography, such as adult content and explicit material
4. Others, such as fake loan scams and illegal advertising

Return a JSON object with the overall classification (legitimate or underground) and reasoning:
{{LLM_JSON_SCHEMA}}
"""


class LLMAnalyzer:
    """LLM 语义分析器，支持 Gemini 和 OpenAI。"""

    def __init__(
        self,
        provider: str = "gemini",
        api_key: Optional[str] = None,
        model: Optional[str] = None,
    ):
        self.provider = (provider or "gemini").lower()
        self.api_key = api_key
        self.model = model
        self.client = None

        self._init_client()

    def _init_client(self):
        if self.provider == "gemini":
            self._init_gemini()
            return
        if self.provider == "openai":
            self._init_openai()
            return
        raise ValueError(f"不支持的provider: {self.provider}")

    def _init_gemini(self):
        try:
            import google.generativeai as genai

            api_key = self.api_key or os.environ.get("GEMINI_API_KEY")
            if not api_key:
                logger.warning("未设置 GEMINI_API_KEY，LLM分析将不可用")
                return

            genai.configure(api_key=api_key)
            self.model = self.model or "gemini-2.5-pro"
            self.client = genai.GenerativeModel(self.model)
            logger.info(f"Gemini 初始化成功: {self.model}")
        except ImportError:
            logger.error("请安装 google-generativeai: pip install google-generativeai")
        except Exception as e:
            logger.error(f"Gemini 初始化失败: {e}")

    def _init_openai(self):
        try:
            from openai import OpenAI

            api_key = self.api_key or os.environ.get("OPENAI_API_KEY")
            if not api_key:
                logger.warning("未设置 OPENAI_API_KEY，LLM分析将不可用")
                return

            self.client = OpenAI(api_key=api_key)
            self.model = self.model or "gpt-4o-mini"
            logger.info(f"OpenAI 初始化成功: {self.model}")
        except ImportError:
            logger.error("请安装 openai: pip install openai")
        except Exception as e:
            logger.error(f"OpenAI 初始化失败: {e}")

    def analyze(self, text: str, urls: List[str], keywords: Dict[str, List[str]]):
        if not self.client:
            logger.warning("LLM客户端未初始化，使用规则分析")
            return self._rule_based_analysis(text, urls, keywords)

        schema = {
            "is_underground": "true/false",
            "category": "benign/gambling/adult/fraud",
            "confidence": "0-100",
            "reasoning": "detailed explanation",
        }

        prompt = ANALYSIS_PROMPT.replace("{LLM_JSON_SCHEMA}", json.dumps(schema, ensure_ascii=False, indent=2)).format(
            text=(text[:1000] if text else "(无)"),
            urls=(", ".join(urls) if urls else "(无)"),
            keywords=(json.dumps(keywords, ensure_ascii=False) if keywords else "(无)"),
        )

        try:
            if self.provider == "gemini":
                return self._analyze_gemini(prompt)
            return self._analyze_openai(prompt)
        except Exception as e:
            logger.error(f"LLM分析失败: {e}")
            return self._rule_based_analysis(text, urls, keywords)

    def _analyze_gemini(self, prompt: str):
        response = self.client.generate_content(prompt)
        return self._parse_response(response.text)

    def _analyze_openai(self, prompt: str):
        response = self.client.chat.completions.create(
            model=self.model,
            messages=[{"role": "user", "content": prompt}],
            temperature=0.1,
        )
        return self._parse_response(response.choices[0].message.content)

    def _parse_response(self, response_text: str):
        try:
            import re

            json_match = re.search(r"\{[^{}]*\}", response_text, re.DOTALL)
            if json_match:
                result = json.loads(json_match.group())
                is_malicious = result.get("is_underground", result.get("is_malicious", False))
                return {
                    "is_malicious": bool(is_malicious),
                    "category": result.get("category", "unknown"),
                    "confidence": result.get("confidence", 0),
                    "reason": result.get("reasoning", result.get("reason", "")),
                    "source": "llm",
                }
        except json.JSONDecodeError:
            pass

        return {
            "is_malicious": False,
            "category": "unknown",
            "confidence": 0,
            "reason": "LLM响应解析失败",
            "source": "llm_error",
        }

    def _rule_based_analysis(self, text: str, urls: List[str], keywords: Dict[str, List[str]]):
        from .config import is_whitelisted, RISK_SCORES

        suspicious_urls = [url for url in urls if not is_whitelisted(url)]

        risk_score = 0
        reasons = []

        if suspicious_urls:
            risk_score += RISK_SCORES["suspicious_url"]
            reasons.append(f"可疑URL: {', '.join(suspicious_urls[:5])}")

        if "gambling" in keywords:
            risk_score += RISK_SCORES["gambling"]
            reasons.append(f"赌博关键词: {', '.join(keywords['gambling'][:5])}")

        if "adult" in keywords:
            risk_score += RISK_SCORES["adult"]
            reasons.append(f"成人关键词: {', '.join(keywords['adult'][:5])}")

        if "fraud" in keywords:
            risk_score += RISK_SCORES["fraud"]
            reasons.append(f"欺诈关键词: {', '.join(keywords['fraud'][:5])}")

        if "gambling" in keywords:
            category = "gambling"
        elif "adult" in keywords:
            category = "adult"
        elif "fraud" in keywords:
            category = "fraud"
        else:
            category = "benign"

        return {
            "is_malicious": risk_score >= 50,
            "category": category,
            "confidence": min(risk_score, 100),
            "reason": "; ".join(reasons) if reasons else "未检测到敏感内容",
            "suspicious_urls": suspicious_urls,
            "source": "rules",
        }


if __name__ == "__main__":
    analyzer = LLMAnalyzer(provider="gemini")

    result = analyzer.analyze(
        text="澳门葡京娱乐城 VIP会员专享 百家乐 德州扑克",
        urls=["xpj123.cc", "baidu.com"],
        keywords={"gambling": ["澳门", "葡京", "百家乐"]},
    )

    print(json.dumps(result, ensure_ascii=False, indent=2))
