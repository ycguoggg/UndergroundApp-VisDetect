import os
class EventHandlers:
    @staticmethod
    async def handle_navigation(route, navi_set):
        if route.request.is_navigation_request():
            navi_set.add(route.request.url)
            print(f'Navigation: {route.request.url}')
            await route.fulfill(status=204)
        else:
            await route.continue_()

    @staticmethod
    async def handle_popups(new_page, navi_set):
        print(f"Popup: {new_page.url}")
        navi_set.add(new_page.url)
        await new_page.close()

    @staticmethod
    async def handle_dialog(dialog):
        print(f"Dialog: {dialog.message}")
        await dialog.accept()

    @staticmethod
    async def allow_download(download, download_path, down_set):
        if len(down_set) < 10 and download.url not in [down.url for down in down_set] and download.suggested_filename.endswith('.apk'):
            down_set.add(download)
            print(f"File download: {download.suggested_filename}")
            await download.save_as(os.path.join(download_path, download.suggested_filename))
            print(f"File download finish: {download.suggested_filename}")
        else:
            await download.cancel()
            print(f"File download cancel: {download.suggested_filename}")

    @staticmethod
    async def allow_download_with_url(download, download_path, down_set, url):
        if len(down_set) < 10 and download.url not in [down.url for down in down_set] and download.suggested_filename.endswith('.apk'):
            down_set.add(download)
            print(f"File download: {download.suggested_filename}")
            await download.save_as(os.path.join(download_path, download.suggested_filename))
            with open("target.txt", "a+") as f:
                f.write(url + '\n')
            print(f"File download finish: {download.suggested_filename}")
        else:
            await download.cancel()
            print(f"File download cancel: {download.suggested_filename}")