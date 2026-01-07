import re

def mk_group(filepath):

    with open(filepath, 'r', encoding='utf-8') as f:
        lines = f.readlines()
    
    domain_to_hash = {}
    ip_dict = {}
    domain_dict = {}
    line_map = {}
    
    try:
        cname_pattern = re.compile(r'CNAME ([^ ]+)')
        hash_pattern = re.compile(r'[01]+')
        line_index = 0
        for line in lines: 
            line = line.strip()
            domain = line.split(' => ')[0]
            hash_ = line.split(' => ')[-1].split(',')[0]
            hash_str = hash_pattern.search(hash_).group()
            domain_to_hash[domain] = hash_str 
            line_map[domain] = line_index
            line_index += 1
            
            for ip in line.split(' => ')[1:-1]:
                cname = cname_pattern.search(ip)
                if cname:
                    parts = cname.group().split('.')
                    if len(parts) > 2:  
                        second_level_domain = '.'.join(parts[-2:])  
                        ip = second_level_domain
                    else:
                        ip = cname        
                if ip not in ip_dict:
                    ip_dict[ip] = set()
                if domain not in domain_dict:
                    domain_dict[domain] = set()
                
                ip_dict[ip].add(domain)
                domain_dict[domain].add(ip)
                     
    except Exception as e:
        print(f'init_error:{e}')
            

    stack = []
    remaining_domains = list(domain_dict.keys())
    cur_group = []
    cur_hash = {}
    groups = []
    while remaining_domains or stack:  
        if not stack:
            #print('dif\n')
            domain = remaining_domains.pop(0)
            stack.append(domain)
            #print(f'{domain}<-')
            if cur_group:
                for domain in cur_group:
                    hash_str = domain_to_hash.pop(domain)
                    if hash_str not in cur_hash:
                        cur_hash[hash_str] = []
                    cur_hash[hash_str].append(domain)
                cur_hash = sorted(cur_hash.items(), key=lambda item: len(item[1]), reverse=True)
                groups.append(cur_hash)
                cur_hash = {}
                cur_group = []
        else:
            
            current_domain = stack.pop(-1)
            #print(f'{current_domain}->')
            cur_group.append(current_domain)
            linked_domains = set()
            for ip in domain_dict.pop(current_domain):
                #print(ip)
                for linked_domain in ip_dict.pop(ip):
                    if linked_domain == current_domain:
                        continue
                    if linked_domain not in stack:
                        linked_domains.add(linked_domain)
                    #print(f'{ip}->{linked_domain}')
                    domain_dict[linked_domain].remove(ip)
            
            for linked_domain in linked_domains:# 
                    
                remaining_domains.remove(linked_domain) 
                stack.append(linked_domain)
                #print(f'{linked_domain}<-')
                
                
    if cur_group:
        for domain in cur_group:
            hash_str = domain_to_hash.pop(domain)
            if hash_str not in cur_hash:
                cur_hash[hash_str] = []
            cur_hash[hash_str].append(domain)
        cur_hash = sorted(cur_hash.items(), key=lambda item: len(item[1]), reverse=True) 
        groups.append(cur_hash)
    
    sorted_groups = sorted(  
    groups,  
    key=lambda group: sum(len(domains) for _, domains in group),  
    reverse=True  
    )
    
    return sorted_groups, line_map
                
def sort_output(filepath, output_path):
    print('sorting...')
    groups, line_map = mk_group(filepath)
    with open(filepath, 'r', encoding='utf-8') as f:
        lines = f.readlines()
    fp = open(output_path, 'w', encoding='utf-8')
    group_num = 0
    for group in groups:
        group_num += 1
        fp.write(f'GROUP-{group_num}\n\n')
        for hash_str, domains in group:
            fp.write(f'simhash:{hash_str}\n')
            for domain in domains:
                line_with_hash = lines[line_map[domain]].strip()
                parts = line_with_hash.split(" => ")[-1].split(', ') 
                filtered_parts = [part for part in parts if not part.startswith("simhash:")]  
                line_without_hash = " => ".join(line_with_hash.split(" => ")[:-1]) + " => " + ", ".join(filtered_parts) 
                fp.write(line_without_hash + '\n')
            fp.write('\n') 
        fp.write('\n')
    fp.close()
    
if __name__ == '__main__':
    filepath = './output/filtered_00000to99999_cn.txt'
    output_path = './output.txt'
    sort_output(filepath, output_path)
        
    