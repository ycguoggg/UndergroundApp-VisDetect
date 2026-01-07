from core.browser_manager import BrowserManager
from core.page_manager import PageManager
from core.auto_tester import AutoTester
from core.event_handlers import EventHandlers
from _utils.logger import configure_logger
from _utils.task_manager import TaskScheduler
import sys
import asyncio

async def main():
    logger = configure_logger()
    async with BrowserManager() as manager:
        scheduler = TaskScheduler()
        miss_rate = await scheduler.process_tasks(manager)
        print(f'Miss rate: {miss_rate:.2%}')

if __name__ == "__main__":
    asyncio.run(main())