from playwright.async_api import async_playwright
from config.settings import settings

class BrowserManager:
    def __init__(self):
        self.playwright = None
        self.browser = None
        self.device = settings.DEVICE

    async def __aenter__(self):
        self.playwright = await async_playwright().start()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.playwright.stop()

    async def create_context(self):
        self.browser = await self.playwright.chromium.launch(
            headless = settings.HEADLESS,
            args = settings.BROWSER_ARGS
        )
        context = await self.browser.new_context(
            **self.playwright.devices[self.device],
            ignore_https_errors=True
        )
        await context.add_init_script(path=settings.STEALTH_JS_PATH)
        return context

    async def close_context(self, context):
        await context.close()
        await self.browser.close()
        self.browser = None
