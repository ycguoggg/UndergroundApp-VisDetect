import os
import re
def extract_domain(filepath, top_domain):
    domain_regex = r'[a-zA-Z0-9]+.'+ top_domain
    pattern = re.compile(domain_regex)
    with open(filepath, 'r', encoding='utf-8') as f:
        lines = f.readlines()
    group_num = 0
    index = 0
    domain_dict = {}
    flag = False
    for line in lines:
        line = line.strip()
        if line.startswith('GROUP'):
            group_num += 1
            index = 0
        elif line.startswith('simhash'):
            index += 1
            flag = True
        elif flag and pattern.search(line):
            domain = pattern.search(line).group()
            domain_dict[domain] = (group_num, index)
            flag = False
    return domain_dict

def modify_domain(filepath):
    domain_dict = {}
    with open(filepath, "r", encoding="utf-8") as f:
        lines = f.readlines()
    urls = set()
    for line in lines:
        urls.add(line.strip())
    for url in urls:
        if "//" not in url:
            continue
        domain = url.split("//")[1]
        domain_dict[domain] = (0, 0)
    return domain_dict

if __name__ == '__main__':
    filename = r"E:/MediaCrawler/xhs_valid_long.txt"
    #top_domain = 'club'
    domain_dict = modify_domain(filename)
    print(domain_dict)


