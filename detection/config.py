#!/usr/bin/env python3
"""
APK 恶意内容检测器 - 配置文件

所有可配置参数的集中管理
可以在主脚本中 import 使用

"""

import os

# ==================== 路径配置 ====================
# 自动获取当前脚本所在目录
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# APK 输入目录 (可以是绝对路径或相对于 BASE_DIR)
APK_FOLDER = r"G:\ocrreleted\goodapk"

# 输出文件目录
OUTPUT_DIR = BASE_DIR
OUTPUT_FILE = os.path.join(OUTPUT_DIR, "detection_results.json")
ABLATION_OCR_OUTPUT = os.path.join(OUTPUT_DIR, "ablation_ocr_only_results.json")
ABLATION_TEXT_OUTPUT = os.path.join(OUTPUT_DIR, "ablation_text_only_results.json")

# ==================== 分析参数 ====================
MAX_RES_IMAGES = 100    # 最多分析的 res 图片数量
MIN_IMAGE_SIZE = 5*1024 # 最小图片大小 (5KB)

# ==================== OCR 配置 ====================
OCR_CONFIG = {
    'paddle': {
        'lang': 'ch',
        'device': 'gpu',
    },
    'deepseek': {
        'model_id': 'Jalea96/DeepSeek-OCR-bnb-4bit-NF4',
        'base_size': 640,
        'image_size': 512,
        'torch_dtype': 'bfloat16',
    }
}

# ==================== URL 域名后缀 ====================
# 已移除易误报的: 'ee', 'me', 'vip', 'co', 'one'
URL_TLDS = [
    'com', 'net', 'org', 'cn', 'cc', 'tv', 'io',
    'app', 'live', 'club', 'xyz', 'top', 'site', 'fun', 'la', 'ms',
    'bet', 'ag', 'sb', 'lv', 'gd', 'tw', 'ceo',
    'vg', 'tt', 'fm', 'pro', 'info', 'biz', 'ws', 'mobi', 'ai', 'so'
]

# ==================== 白名单域名 ====================
URL_WHITELIST = [
    # 电商平台
    'suning.com', 'jd.com', 'taobao.com', 'tmall.com', 'alibaba.com', 'amazon.com',
    'pinduoduo.com', 'vip.com', 'dangdang.com', 'gome.com', 'meituan.com',
    'tb.cn',  # 淘宝短链
    # 社交/支付
    'qq.com', 'weixin.com', 'wechat.com', 'weibo.com', 'alipay.com', 'tencent.com',
    'baidu.com', 'sina.com', 'sohu.com', 'netease.com', '163.com', '126.com',
    # 视频/音乐
    'bilibili.com', 'youku.com', 'iqiyi.com', 'douyin.com', 'kuaishou.com',
    'music.163.com', 'kugou.com', 'kuwo.com', 'qqmusic.com',
    # 科技公司
    'apple.com', 'microsoft.com', 'google.com', 'facebook.com', 'huawei.com',
    'xiaomi.com', 'oppo.com', 'vivo.com', 'meizu.com', 'lenovo.com',
    # 金融（正规）
    'icbc.com', 'ccb.com', 'abc.com', 'boc.com', 'cmbchina.com',
    # 新闻/财经
    'egsea.com',  # 证券时报 e公司
    # 其他常见
    'zhihu.com', 'csdn.net', 'jianshu.com', 'github.com', 'gitee.com',
    'ctrip.com', 'qunar.com', 'dianping.com', 'eleme.com',
    # 图片/摄影网站
    'peachgun.com',  # 摄影网站
]

# ==================== 敏感关键词 ====================
VLM_FAKE_URL_BLACKLIST = [
    'googleusercontent.com', 'vecteezy.com', 'imgur.com', 'imgure.com',
    'ptechmedia.com', 'static.vecteezy.com', 'example.com', 'example.org',
    'example.net', 'wp-content', 'static.', 'cdn.', 'img.', 'image.',
    'lh3.googleusercontent', 'i.imgur'
]

# 赌博相关关键词（不再包含"官方"等宽泛词汇）
GAMBLING_KEYWORDS = [
    '澳门', '葡京', '新葡京', '银河', '新濠', '永利', '威尼斯', '威尼斯人',
    '金沙', '美高梅', '巴黎人', '濠天地',
    'macau', 'lisboa', 'galaxy', 'sands', 'wynn', 'venetian', 'mgm', 'melco',
    '娱乐城', '娱乐场', '博彩', '菠菜', '棋牌', '彩票', '投注', '下注',
    '百家乐', '德州', '牛牛', '炸金花', '龙虎', '时时彩', '六合彩',
    '开元', '太阳城', '皇冠', '星际', '大发', '电玩', '捕鱼',
    '首存', '返水', '彩金', '盘口', '赔率'
]

# 直接判定恶意的核心关键词（检测到即黑产）
CRITICAL_KEYWORDS = [
    # 澳门赌场品牌 - 100%恶意
    '澳门', '澳門', '葡京', '新葡京', '银河', '銀河', '新濠', '永利', 
    '威尼斯', '威尼斯人', '金沙', '美高梅', '巴黎人', '濠天地',
    'macau', 'lisboa', 'wynn', 'venetian', 'mgm', 'melco',
    # 赌博核心术语 - 100%恶意
    '娱乐城', '娛樂城', '娱乐场', '博彩', '百家乐', '百家樂',  '六合彩', '时时彩', '時時彩',
    '开元', '開元', '太阳城', '太陽城', '皇冠',
    # 成人核心词 - 100%恶意
    'sex', '约炮', '約砲', '一夜情', '18禁', '色情','可飞'
    # 赢咖等黑产品牌
    '赢咖', '贏咖'
]

# 灰色地带关键词（正常APP也可能有，需要结合URL等强证据判定）
# 移除了"官方"、"官网"等正常APP常用词
GRAY_KEYWORDS = [
    '秀场', 'vip', '福利',
    '交友', '同城', '附近', '美女', '帅哥',
    '彩票', '投注',
    '欧洲杯', '世界杯', '足彩', '体彩'
]

# 色情/约会相关关键词（降低误报，移除宽泛词汇）
# 移除：视频、直播、交友、约 - 这些正常APP也常用
ADULT_KEYWORDS = [
    '秀场', '约炮', '私聊', '陪玩',
    '激情', '寂寞', '刺激', '午夜', '深夜',
    '性感', '诱惑', '私密', '18+'
]

# 视觉元素关键词 - 只在OCR文本中检测，不用于VLM描述（VLM描述容易产生幻觉）
# 这些关键词需要同时满足其他条件才能判定
GAMBLING_VISUAL_KEYWORDS = [
    # 只保留非常确定的赌博元素词
    'casino', 'slot', 'roulette', 'gambling',
    '筹码', '骰子', '老虎机', '轮盘', '金币'
]

ADULT_VISUAL_KEYWORDS = [
    # 只保留明确的成人暗示词
    'bikini', 'sexy',
    '比基尼', '性感'
]


# ==================== 风险评分规则 ====================
RISK_SCORES = {
    'suspicious_url': 50,    # 可疑URL (非白名单)
    'gambling': 40,          # 赌博关键词
    'fraud': 35,             # 欺诈关键词
    'adult': 30,             # 成人关键词
}

# ==================== 判定阈值 ====================
VERDICT_THRESHOLDS = {
    'MALICIOUS_HIGH': 70,    # ≥70 MALICIOUS (HIGH)
    'MALICIOUS_MEDIUM': 50,  # 50-69 MALICIOUS (MEDIUM)
    'SUSPICIOUS': 30,        # 30-49 SUSPICIOUS (MEDIUM)
    'REVIEW_NEEDED': 1,      # 1-29 REVIEW_NEEDED (LOW)
    # 0 = BENIGN (HIGH)
}

# ==================== OCR 垃圾过滤 ====================
# 已知的 OCR 误识别模式
OCR_GARBAGE_PATTERNS = [
    'eea', 'aee', 'eee', 'ooo', 'iii',
    'thetra', 'thetrame',
    'welco', 'welcom',
    'insvip', 'svip',
    'iphon', 'iphone',
    'eeaee',
]

# 正则过滤规则
OCR_GARBAGE_REGEX = [
    r'^[aeio]+$',           # 纯元音
    r'^[bcdfg]+$',          # 纯辅音
    r'^(.)\1{2,}',          # 3个以上重复字符开头
    r'^the[a-z]{2,4}$',     # the开头的短词
    r'^[a-z]{1,2}\d{1,2}$', # 1-2字母+1-2数字
    r'^\d{1,2}[a-z]{1,2}$', # 1-2数字+1-2字母
]

# ==================== 图标搜索模式 ====================
ICON_PATTERNS = [
    'res/mipmap-*dpi/ic_launcher*.png',
    'res/mipmap-*dpi/icon*.png',
    'res/drawable-*dpi/ic_launcher*.png',
    'res/drawable-*dpi/icon*.png',
    'res/mipmap*/ic_launcher*.png',
    'res/drawable*/icon*.png',
]

ICON_KEYWORDS = ['ic_launcher', 'icon', 'logo', 'app_icon']

# ==================== 图片搜索模式 ====================
RES_IMAGE_PATTERNS = [
    'res/**/*.png',
    'res/**/*.jpg',
    'res/**/*.webp',
    'assets/**/*.png',
    'assets/**/*.jpg',
]


# ==================== 辅助函数 ====================
def get_verdict(risk_score):
    """根据风险分数获取判定结果"""
    if risk_score >= VERDICT_THRESHOLDS['MALICIOUS_HIGH']:
        return 'MALICIOUS', 'HIGH'
    elif risk_score >= VERDICT_THRESHOLDS['MALICIOUS_MEDIUM']:
        return 'MALICIOUS', 'MEDIUM'
    elif risk_score >= VERDICT_THRESHOLDS['SUSPICIOUS']:
        return 'SUSPICIOUS', 'MEDIUM'
    elif risk_score >= VERDICT_THRESHOLDS['REVIEW_NEEDED']:
        return 'REVIEW_NEEDED', 'LOW'
    else:
        return 'BENIGN', 'HIGH'


def is_whitelisted(url):
    """检查URL是否在白名单中"""
    if not url:
        return False
    url_lower = url.lower()
    for whitelisted in URL_WHITELIST:
        if url_lower == whitelisted or url_lower.endswith('.' + whitelisted):
            return True
    return False


# ==================== 配置验证 ====================
if __name__ == "__main__":
    print("=" * 60)
    print("APK 恶意内容检测器 - 配置验证")
    print("=" * 60)
    
    print(f"\n📁 路径配置:")
    print(f"  基础目录: {BASE_DIR}")
    print(f"  APK 目录: {APK_FOLDER}")
    print(f"  输出文件: {OUTPUT_FILE}")
    
    print(f"\n📊 分析参数:")
    print(f"  最大 res 图片数: {MAX_RES_IMAGES}")
    print(f"  最小图片大小: {MIN_IMAGE_SIZE / 1024:.0f} KB")
    
    print(f"\n🔗 URL 配置:")
    print(f"  TLD 数量: {len(URL_TLDS)}")
    print(f"  白名单数量: {len(URL_WHITELIST)}")
    
    print(f"\n📝 敏感关键词:")
    for cat, kws in SENSITIVE_KEYWORDS.items():
        print(f"  {cat}: {len(kws)} 个")
    
    print(f"\n⚖️ 风险评分:")
    for key, score in RISK_SCORES.items():
        print(f"  {key}: +{score}")
    
    print(f"\n📈 判定阈值:")
    for key, threshold in VERDICT_THRESHOLDS.items():
        print(f"  {key}: ≥{threshold}")
    
    print("\n✅ 配置验证完成!")
