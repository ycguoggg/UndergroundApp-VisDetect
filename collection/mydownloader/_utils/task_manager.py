import asyncio
from asyncio import Semaphore
from tqdm import tqdm
from core.auto_tester import AutoTester
from core.info_extract import extract_domain, modify_domain
from config.settings import settings

class TaskScheduler:
    def __init__(self):
        self.batch_size = settings.BATCH_SIZE
        self.concurrency = settings.CONCURRENCY
        self.semaphore = Semaphore(settings.CONCURRENCY)  # 控制并发数
        self.miss_num = 0
        domain_dict = extract_domain(settings.DOMAINS_ROOT, settings.TOP_DOMAIN)
        #domain_dict = modify_domain(settings.DOMAINS_ROOT)
        self.domains = list(domain_dict.keys())
        self.poses = list(domain_dict.values())

    async def process_tasks(self, BrowserManager):
        total_batches = (len(self.domains) + self.batch_size - 1) // self.batch_size  # 计算总的批次数
        with tqdm(total=len(self.domains), desc='Downloading') as pbar:
            for batch_num in range(total_batches):
                start_index = batch_num * self.batch_size
                end_index = min((batch_num + 1) * self.batch_size, len(self.domains))
                context = await BrowserManager.create_context()
                tasks = [self._process_task(self.domains[i], self.poses[i], context) for i in range(start_index, end_index)]
                for task in asyncio.as_completed(tasks):
                    try:
                        flag = await asyncio.wait_for(task, timeout=600)
                        if not flag:
                            self.miss_num += 1
                    except Exception as e:
                        print(f"Error downloading: {e}")
                    pbar.update(1)
                await asyncio.sleep(600) 
                await BrowserManager.close_context(context)
        return self.miss_num / len(self.domains)

    async def _process_task(self, domain, pos, context):
        """
        处理单个任务，模拟实际的任务操作
        """
        async with self.semaphore:
            auto_tester = AutoTester(context)
            pic_path = f'{auto_tester.pic_path}\\{auto_tester.top_domain}\\{pos[0]}_{pos[1]}_{domain}.png'
            #pic_path = f'{auto_tester.pic_path}\\{pos[0]}_{pos[1]}_{domain.split("/")[0]}.png'
            if not await auto_tester.main_test(target=domain, mode='domain', pic_path=pic_path):
                return False
            tested_sub_num = 0
            while auto_tester.navigation and tested_sub_num <= auto_tester.subpages_limit:
                url = auto_tester.navigation.pop()
                if url in auto_tester.history:
                    continue
                auto_tester.history.add(url)
                print(f'New Page: {url}')
                tested_sub_num += 1
                pic_path = f'{auto_tester.pic_path}\\{auto_tester.top_domain}\\{domain}\\new_page_{tested_sub_num}.png'
                #pic_path = f'{auto_tester.pic_path}\\{domain.split("/")[0]}\\new_page_{tested_sub_num}.png'
                await auto_tester.main_test(target=url, mode='url', pic_path=pic_path)
            return True
