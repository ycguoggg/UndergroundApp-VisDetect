import os

class Settings:
    """
    APK下载器配置
    
    可通过环境变量覆盖:
    - DOWNLOAD_TOP_DOMAIN: 顶级域名
    - DOWNLOAD_DOMAINS_ROOT: 域名列表文件路径
    - DOWNLOAD_SCREENSHOT_ROOT: 截图保存目录
    - DOWNLOAD_APK_ROOT: APK下载目录
    """
    
    # 顶级域名 (可通过环境变量覆盖)
    TOP_DOMAIN = os.environ.get("DOWNLOAD_TOP_DOMAIN", "com")
    
    # 域名列表文件路径
    DOMAINS_ROOT = os.environ.get(
        "DOWNLOAD_DOMAINS_ROOT", 
        "./input/domains.txt"
    )
    
    # 截图保存目录
    SCREENSHOT_ROOT = os.environ.get(
        "DOWNLOAD_SCREENSHOT_ROOT",
        "./output/screenshots"
    )
    
    # APK下载目录
    DOWNLOAD_ROOT = os.environ.get(
        "DOWNLOAD_APK_ROOT",
        f"./output/apks/{TOP_DOMAIN}"
    )
    
    # 并发设置
    BATCH_SIZE = 300      # 每批处理数量
    CONCURRENCY = 30      # 并发页面数
    TIMEOUT = 600         # 超时时间(秒)
    MAX_SUB_PAGES = 10    # 单个页面最多子页数
    
    # 浏览器设置
    STEALTH_JS_PATH = os.path.join(os.path.dirname(__file__), "../js/stealth.min.js")
    DEVICE = "Pixel 5"    # 模拟设备
    HEADLESS = True       # 无头模式
    BROWSER_ARGS = ['--disable-blink-features=AutomationControlled']

settings = Settings()