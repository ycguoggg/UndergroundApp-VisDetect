from core.event_handlers import EventHandlers
import asyncio

class PageManager:
    def __init__(self, page):
        self.page = page

    async def init_page(self, url, download_path, navi_set, down_set):
        self.page.on('download', lambda download: asyncio.ensure_future(
            EventHandlers.allow_download(download, download_path, down_set)))
            #EventHandlers.allow_download_with_url(download, download_path, down_set, url)))
        self.page.on('popup', lambda popup: asyncio.ensure_future(
            EventHandlers.handle_popups(popup, navi_set)))
        self.page.on("dialog", lambda dialog: asyncio.ensure_future(
            EventHandlers.handle_dialog(dialog)))

        try:
            await self.page.goto(url, wait_until='commit')
            await self._handle_navigation()
            await self._wait_for_page_load()
            await self._setup_route(navi_set)
            return True
        except Exception as e:
            if "net::ERR_ABORTED" not in str(e):
                raise e
            return False

    async def _handle_navigation(self):
        try:
            async with self.page.expect_navigation(timeout=15000):
                pass
        except:
            pass

    async def _wait_for_page_load(self):
        try:
            await self.page.wait_for_load_state('load', timeout=10000)
        except:
            pass

    async def _setup_route(self, navi_set):
        await self.page.route('**/*', lambda route: asyncio.ensure_future(
            EventHandlers.handle_navigation(route, navi_set)))
    
