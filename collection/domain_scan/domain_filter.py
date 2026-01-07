import re  
import os  
from tqdm import tqdm  
import asyncio  
import aiohttp  
import content_filter
import simhash
import sort 
import sys

MAX_CONCURRENT_TASKS = 10000
#semaphore = asyncio.Semaphore(MAX_CONCURRENT_TASKS) 

async def domain_filter(filename, top_domain):
    url_tag_list = [] 
    cur_dir = os.path.abspath(os.getcwd())  
    domain_dict_dir = os.path.join(cur_dir, 'domain_dict/')  
    filepath = os.path.join(domain_dict_dir, os.path.basename(filename))  
      
    url_tag_list = await all_tasks(filepath, filename, top_domain)
    if url_tag_list:
        return None
    
async def get(url):
    tqdm.write(f'start {url}...')  
    #print(f'start {url}...')
    timeout = aiohttp.ClientTimeout(total=300)  
    conn = aiohttp.TCPConnector(ssl=False)
    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/58.0.3029.110 Safari/537.36'  
    }  
    async with aiohttp.ClientSession(timeout=timeout, connector=conn, headers=headers) as session:  
        try:  
            async with session.get(url) as response:  
                html_content = await response.text(encoding='utf-8')
                
                return html_content
        except Exception as e:  
            #tqdm.write(f"Failed to fetch {url}: {e}")  
            return None
  
async def html_parser(semaphore, filename, url, line):
    async with semaphore:
        content = await get(url)
    if content is None or len(content) == 0:  
        return None
    #cf = content_filter.ContentFilter(content)
    sim_hash = simhash.SimHash()
    hashstr = sim_hash.simHash(content)
    #tag, action = cf.type_classifier()
    tag, action = '', ''
    output_filename = 'filtered_' + os.path.basename(filename)
    cur_dir = os.path.abspath(os.getcwd())  
    output_dir = os.path.join(cur_dir, 'output/')    
    output_path = os.path.join(output_dir, output_filename)
    
    if tag!='' and action != '':  
        tqdm.write(f'{url}(length:{len(content)}) - {tag} - {action}')  
        with open(output_path, 'a+', encoding='utf-8') as fp:  
            fp.write(line + f' => simhash:{hashstr}, tags: {tag}, actions: {action}, length: {len(content)}\n') 
        return (url, tag, action)
    elif action!='':
        tqdm.write(f'{url}(length:{len(content)}) - {action}')
        with open(output_path, 'a+', encoding='utf-8') as fp:  
            fp.write(line + f' => simhash:{hashstr}, actions: {action}, length: {len(content)}\n') 
        return (url, tag, action)
    elif tag!='':
        tqdm.write(f'{url}(length:{len(content)}) - {tag}')
        with open(output_path, 'a+', encoding='utf-8') as fp:  
            fp.write(line + f' => simhash:{hashstr}, tags: {tag}, length: {len(content)}\n') 
        return (url, tag, action)
    else:
        tqdm.write(f'{url}(length:{len(content)}) - None.')
        with open(output_path, 'a+', encoding='utf-8') as fp:  
            fp.write(line + f' => simhash:{hashstr}, length: {len(content)}\n') 
        return None
  
async def all_tasks(filepath, filename, top_domain):
    semaphore = asyncio.Semaphore(MAX_CONCURRENT_TASKS)
    total_domains = 0
    tasks = []
    with open(filepath, 'r', encoding='utf-8') as fp:  
        lines = fp.readlines()  
    regex = r'[a-zA-Z0-9]+\.' + re.escape(top_domain)  
    pattern = re.compile(regex)

    for line in lines:  
        line = line.strip()
        try:
            domain = pattern.search(line).group()
        except:
            continue
        total_domains += 1
        tasks.append(asyncio.create_task(html_parser(semaphore, filename, 'http://' + domain, line)))

    with tqdm(total=total_domains, desc="Processing domains", file=sys.stdout, unit="domain") as pbar:
        for i, task in enumerate(asyncio.as_completed(tasks)):   
            await task
            pbar.update(1)
    
    #return url_tag_list

  

def run_domain_filter(filename): 
    try:
        top_domain = filename.split('_')[1].split('.')[0]
        print(f'Top domain: {top_domain}')
    except Exception as e:
        #print(e)
        print('invalid filename.')
        return
    cur_dir = os.path.abspath(os.getcwd())
    output_filename = 'filtered_' + os.path.basename(filename)  
    output_dir = os.path.join(cur_dir, 'output/')   
    output_path = os.path.join(output_dir, output_filename)
    fp = open(output_path, 'w', encoding='utf-8').close
    
    asyncio.run(domain_filter(filename, top_domain))
    

            
    
if __name__ == '__main__':
    #filename = {your decription}_{domain}.txt
    filename = '00000to99999_vip.txt'
    run_domain_filter(filename)
    
