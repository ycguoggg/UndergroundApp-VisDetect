#!/usr/bin/env python3
import subprocess
import sys
import re
from concurrent.futures import ThreadPoolExecutor

def resolve_domain(domain):
    domain = domain.strip()
    if not domain:
        return None
    
    try:
        # 使用 dig 获取完整的解析过程
        # +trace 可能会太慢，我们直接解析 ANSWER SECTION
        cmd = ["dig", domain, "+answer"]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        
        if not result.stdout.strip():
            return f"{domain} => [No Answer]"

        # 提取 ANSWER SECTION
        answer_section = False
        chain = [domain]
        
        for line in result.stdout.split('\n'):
            if ";; ANSWER SECTION:" in line:
                answer_section = True
                continue
            if answer_section and line.strip() == "":
                answer_section = False
                continue
            
            if answer_section:
                parts = line.split()
                if len(parts) >= 5:
                    record_type = parts[3]
                    value = parts[4].rstrip('.')
                    if record_type == 'CNAME':
                        chain.append(f"CNAME {value}")
                    elif record_type == 'A':
                        chain.append(value)
        
        if len(chain) == 1:
            return f"{domain} => [No Answer]"
            
        # 保持顺序并去重
        final_chain = []
        for item in chain:
            if item not in final_chain:
                final_chain.append(item)
        
        return " => ".join(final_chain)
    
    except Exception as e:
        return f"{domain} => [Error: {str(e)}]"

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 batch_nslookup.py <input_file>")
        sys.exit(1)
    
    input_file = sys.argv[1]
    
    with open(input_file, 'r') as f:
        domains = [line.strip() for line in f if line.strip()]
    
    # 使用线程池加速批量查询
    with ThreadPoolExecutor(max_workers=100) as executor:
        # 使用 as_completed 实时输出结果，避免缓冲区积压
        from concurrent.futures import as_completed
        future_to_domain = {executor.submit(resolve_domain, domain): domain for domain in domains}
        for future in as_completed(future_to_domain):
            res = future.result()
            if res:
                print(res)
                sys.stdout.flush()

if __name__ == "__main__":
    main()
