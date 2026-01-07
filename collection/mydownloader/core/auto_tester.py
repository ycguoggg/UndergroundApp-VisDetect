from config.settings import settings
from core.page_manager import PageManager
from core.ocr import page_ocr, get_size
from core.qrcode import identify_qrcode
import asyncio

class AutoTester:
    def __init__(self, context):
        self.download_path = settings.DOWNLOAD_ROOT
        self.pic_path = settings.SCREENSHOT_ROOT
        self.subpages_limit = settings.MAX_SUB_PAGES
        self.top_domain = settings.TOP_DOMAIN
        self.context = context
        self.page = None
        self.page_manager = None
        self.history = set()
        self.navigation = set()
        self.download = set()
    
    def page_QRcode(self, pic_path):
        urls = identify_qrcode(pic_path)
        for url in urls:
            self.navigation.add(url)

    async def page_close(self):
        if self.page is not None and not self.page.is_closed():
            await self.page.close()
        self.page = None
        self.page_manager = None

    async def target_init(self, target, mode):
        if mode == 'url':
            return await self.url_mode(target)
        elif mode =='domain':
            return await self.domain_mode(target)
        else:
            print('Invalid Mode!')
            return False

    async def url_mode(self, url):
        try:
            page = await self.context.new_page()
            page_manager = PageManager(page)
            await page_manager.init_page(url, self.download_path, self.navigation, self.download)
            self.history.add(url)
        except Exception as e:
            print(f"{url} Error: {e}")
            if not page.is_closed():
                await page.close()
            return False
        self.page = page
        self.page_manager = page_manager
        return True
    
    async def domain_mode(self, domain):
        ishttps = True
        url = f'https://{domain}'
        try:
            page = await self.context.new_page()
            page_manager = PageManager(page)
            await page_manager.init_page(url, self.download_path, self.navigation, self.download)
            self.history.add(url)
        except Exception as e:
            print(f"{domain} https Error: {e}")
            ishttps = False
            if not page.is_closed():
                await page.close()
        if not ishttps:
            url = f'http://{domain}'
            try:
                page = await self.context.new_page()
                page_manager = PageManager(page)
                await page_manager.init_page(url, self.download_path, self.navigation, self.download)
                self.history.add(url)
            except Exception as e:
                print(f"{domain} http Error: {e}")
                if not page.is_closed():
                    await page.close()
                return False
        self.page = page
        self.page_manager = page_manager
        return True

    async def _take_screenshot(self, pic_path):
        try:
            await self.page.screenshot(path=pic_path, omit_background=True, full_page=True)
            print(f'已保存截图: {pic_path}')
            return True
        except Exception as e:
            print(f"{pic_path} 保存截图失败 {e}")
            return False

    async def point_click(self, pic_path):
        try:
            width, height = await self._get_page_dimensions()
            pic_height, pic_width = get_size(pic_path)
            rate = height / pic_height
            tables = page_ocr(pic_path)
            for table in tables:
                x, y = self._calculate_click_position(table, rate)
                await self._simulate_clicks(x, y)
            return True
        except Exception as e:
            print(e)
            return False

    async def _get_page_dimensions(self):
        return await self.page.evaluate('''() => [
            document.documentElement.scrollWidth,
            document.documentElement.scrollHeight
        ]''')

    def _calculate_click_position(self, table, rate):
        a = sum(point[0] for point in table) / 4 * rate
        b = sum(point[1] for point in table) / 4 * rate
        return a, b

    async def _simulate_clicks(self, x, y):
        js_handlers = await self._get_elements_at_point(x, y)
        await self._disable_pointer_events()
        await self._try_click_elements(js_handlers)

    async def _get_elements_at_point(self, x, y):
        return await self.page.evaluate_handle("""
            (coords) => {
                const [x, y] = coords;
                const elements = document.elementsFromPoint(x, y);
                let elements_to_click = [];
                let pre_element = null;
                elements.forEach((element, index) => {
                    if (pre_element && element.contains(pre_element)) {
                        return;
                    }
                    if (element.tagName === 'FRAME') {
                        framedocument = element.contentDocument;
                        const frame_elements = framedocument.elementsFromPoint(x, y);
                        let pre_frame_element = null;
                        frame_elements.forEach((frame_element, index) => {
                            if (pre_frame_element && frame_element.contains(pre_frame_element)) {
                                return;
                            }
                            elements_to_click.push(frame_element);
                            pre_frame_element = frame_element;
                        });
                    }
                    elements_to_click.push(element);
                    pre_element = element;
                });
                return [...new Set(elements_to_click)];
            }""", (x, y))

    async def _disable_pointer_events(self):
        await self.page.evaluate('''() => {
            const elements = document.querySelectorAll('*');
            elements.forEach(element => {
                element.style.pointerEvents = 'none';
            });

            const iframes = document.querySelectorAll('iframe');
            iframes.forEach(iframe => {
                try {
                    const iframeDoc = iframe.contentDocument || iframe.contentWindow.document;
                    const iframeChildren = iframeDoc.querySelectorAll('*');
                    iframeChildren.forEach(child => {
                        child.style.pointerEvents = 'none';
                    });
                } catch (e) {
                    console.error("无法访问 iframe 文档: ", e);
                }
            });
        }''')

    async def _try_click_elements(self, js_handlers):
        length = await js_handlers.get_property('length')
        num = await length.json_value()
        for i in range(num):
            element_handle = await js_handlers.get_property(str(num - 1 - i))
            await element_handle.evaluate('''(element) => {
                element.style.pointerEvents = 'auto';
                const children = element.querySelectorAll('*');
                children.forEach(child => {
                    child.style.pointerEvents = 'auto';
                }); 
            }''')
            try:
                await element_handle.tap(force = True)
            except:
                pass
            await asyncio.sleep(1)
        await asyncio.sleep(10)
    
    async def main_test(self, target, mode, pic_path):
        try:
            if not await self.target_init(target, mode):
                return False
            if not await self._take_screenshot(pic_path):
                return False
            if not await self.point_click(pic_path):
                return False
            self.page_QRcode(pic_path)
            await self.page_close()
            return True
        except Exception as e:
            raise e
            return False
        finally:
            await self.page_close()
    




