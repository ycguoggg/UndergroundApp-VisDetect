#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
安全的 URL 追踪工具 - 用于追踪黑产网站的跳转记录 (多线程版本)
"""

import json
import socket
import hashlib
import re
from pathlib import Path
from typing import Dict, List, Set, Optional
from urllib.parse import urlparse
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock

try:
    import requests
    from requests.adapters import HTTPAdapter
    from requests.packages.urllib3.util.retry import Retry
except ImportError:
    print("错误: 需要安装 requests 库")
    print("请运行: pip install requests")
    exit(1)

try:
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except ImportError:
    pass  # urllib3 是可选的，仅用于禁用 SSL 警告

import json
import socket
import hashlib
import requests
import re
from pathlib import Path
from urllib.parse import urlparse
from typing import Set, List, Dict, Optional
import time
from collections import defaultdict

# 安全配置
TIMEOUT = 10  # 请求超时时间
MAX_REDIRECTS = 10  # 最大跳转次数
USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
VERIFY_SSL = False  # 黑产网站通常证书有问题
MAX_CONTENT_LENGTH = 5 * 1024 * 1024  # 最大下载 5MB

class SafeURLTracer:
    def __init__(self, json_file: str, output_folder: str, result_file: str):
        self.json_file = Path(json_file)
        self.output_folder = Path(output_folder)
        self.result_file = Path(result_file)
        
        # 加载已存在的 URL
        self.existing_urls = self._load_existing_urls()
        print(f"✓ 已加载 {len(self.existing_urls)} 个已存在的 URL")
        
    def _load_existing_urls(self) -> Set[str]:
        """从 output_copy 文件夹中加载所有已存在的 URL"""
        existing = set()
        
        if not self.output_folder.exists():
            print(f"⚠️  文件夹不存在: {self.output_folder}")
            return existing
        
        # 遍历所有 txt 文件
        for txt_file in self.output_folder.glob('*.txt'):
            try:
                with open(txt_file, 'r', encoding='utf-8', errors='ignore') as f:
                    for line in f:
                        # 提取 URL（格式: "domain => ..."）
                        match = re.match(r'^([^\s]+)\s*=>', line)
                        if match:
                            url = match.group(1).strip()
                            # 标准化 URL
                            if not url.startswith('http'):
                                url = f'http://{url}'
                            existing.add(url)
            except Exception as e:
                print(f"⚠️  读取 {txt_file.name} 时出错: {e}")
        
        return existing
    
    def extract_urls_from_json(self) -> List[str]:
        """从 final.json 提取所有 URL"""
        print(f"\n正在读取 {self.json_file}...")
        
        with open(self.json_file, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        urls = []
        for entry in data:
            url = entry.get('url', '')
            if url:
                urls.append(url)
        
        print(f"✓ 从 JSON 中提取了 {len(urls)} 个 URL")
        return urls
    
    def filter_new_urls(self, all_urls: List[str]) -> List[str]:
        """过滤出新的 URL"""
        new_urls = []
        
        for url in all_urls:
            # 标准化 URL 用于比较
            normalized = url if url.startswith('http') else f'http://{url}'
            
            if normalized not in self.existing_urls:
                new_urls.append(url)
        
        print(f"✓ 发现 {len(new_urls)} 个新 URL 需要追踪")
        return new_urls
    
    def _create_session(self) -> requests.Session:
        """为每个线程创建独立的 session (线程安全)"""
        session = requests.Session()
        session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Connection': 'close',  # 重要: 避免保持连接
        })
        return session
    
    def resolve_dns(self, domain: str) -> Optional[str]:
        """解析域名的 IP 地址"""
        try:
            # 使用 socket 获取 A 记录
            ip = socket.gethostbyname(domain)
            return ip
        except socket.gaierror:
            return None
        except Exception as e:
            return None
    
    def calculate_simhash(self, content: str) -> str:
        """计算内容的 simhash（简化版）"""
        # 使用 MD5 作为简化的 hash
        hash_obj = hashlib.md5(content.encode('utf-8', errors='ignore'))
        hash_hex = hash_obj.hexdigest()
        
        # 转换为二进制字符串（64位）
        hash_int = int(hash_hex, 16)
        binary = bin(hash_int)[2:].zfill(128)[:64]
        
        return binary
    
    def trace_url(self, url: str) -> Dict:
        """安全追踪单个 URL"""
        result = {
            'url': url,
            'redirect_chain': [],
            'final_ip': None,
            'simhash': None,
            'length': 0,
            'error': None
        }
        
        # 确保 URL 有协议
        if not url.startswith('http'):
            url = f'http://{url}'
        
        try:
            # 解析域名
            parsed = urlparse(url)
            domain = parsed.netloc or parsed.path.split('/')[0]
            
            # DNS 解析
            ip = self.resolve_dns(domain)
            if ip:
                result['final_ip'] = ip
                result['redirect_chain'].append(domain)
                if ip.startswith('CNAME'):
                    result['redirect_chain'].append(ip)
                else:
                    result['redirect_chain'].append(ip)
            
            # 安全请求（带超时和重定向追踪）
            session = requests.Session()
            session.verify = VERIFY_SSL
            session.max_redirects = MAX_REDIRECTS
            
            headers = {
                'User-Agent': USER_AGENT,
                'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                'Accept-Language': 'en-US,en;q=0.5',
                'Connection': 'close'  # 重要：关闭持久连接，防止挂起
            }
            
            # 发送请求（流式，避免下载大文件）
            response = session.get(
                url,
                headers=headers,
                timeout=TIMEOUT,
                allow_redirects=True,
                stream=True
            )
            
            # 记录跳转链
            if response.history:
                for resp in response.history:
                    result['redirect_chain'].append(resp.url)
            
            # 读取内容（限制大小）
            content_parts = []
            total_size = 0
            
            for chunk in response.iter_content(chunk_size=8192, decode_unicode=False):
                if chunk:
                    content_parts.append(chunk)
                    total_size += len(chunk)
                    if total_size > MAX_CONTENT_LENGTH:
                        break
            
            content = b''.join(content_parts)
            result['length'] = total_size
            
            # 计算 simhash
            try:
                text_content = content.decode('utf-8', errors='ignore')
                result['simhash'] = self.calculate_simhash(text_content)
            except:
                result['simhash'] = '0' * 64
            
        except requests.exceptions.Timeout:
            result['error'] = 'Timeout'
        except requests.exceptions.TooManyRedirects:
            result['error'] = 'Too many redirects'
        except requests.exceptions.SSLError:
            result['error'] = 'SSL Error'
        except requests.exceptions.ConnectionError as e:
            result['error'] = f'Connection Error: {str(e)[:50]}'
        except Exception as e:
            result['error'] = f'Error: {str(e)[:100]}'
        
        return result
    
    def format_result(self, result: Dict) -> str:
        """格式化结果为文件格式"""
        url = result['url'].replace('http://', '').replace('https://', '')
        
        # 构建跳转链
        chain_parts = [url]
        
        if result['redirect_chain']:
            chain_parts.extend(result['redirect_chain'])
        
        chain_str = ' => '.join(chain_parts)
        
        # 添加 simhash 和 length
        if result['simhash']:
            chain_str += f" => simhash:{result['simhash']}"
        
        if result['error']:
            chain_str += f", error: {result['error']}"
        
        chain_str += f", length: {result['length']}"
        
        return chain_str
    
    def trace_all_urls(self, urls: List[str]):
        """追踪所有新 URL"""
        print(f"\n开始追踪 {len(urls)} 个新 URL...")
        print("=" * 60)
        
        results = []
        
        for i, url in enumerate(urls, 1):
            print(f"\n[{i}/{len(urls)}] 追踪: {url}")
            
            result = self.trace_url(url)
            results.append(result)
            
            # 显示结果
            formatted = self.format_result(result)
            print(f"  ✓ {formatted[:100]}...")
            
            # 写入文件（实时写入，防止丢失）
            with open(self.result_file, 'a', encoding='utf-8') as f:
                f.write(formatted + '\n')
            
            # 礼貌延迟（避免被封）
            time.sleep(0.5)
        
        print("\n" + "=" * 60)
        print(f"✓ 完成！结果已保存到: {self.result_file}")
        
        # 统计
        success_count = sum(1 for r in results if not r['error'])
        error_count = len(results) - success_count
        
        print(f"\n统计:")
        print(f"  成功: {success_count}")
        print(f"  失败: {error_count}")
        
        if error_count > 0:
            error_types = defaultdict(int)
            for r in results:
                if r['error']:
                    error_types[r['error'].split(':')[0]] += 1
            
            print(f"\n错误分类:")
            for err_type, count in error_types.items():
                print(f"  {err_type}: {count}")


def main():
    import argparse
    from pathlib import Path
    
    parser = argparse.ArgumentParser(description="URL跳转追踪工具")
    parser.add_argument('--json', '-j', type=str, default='final.json',
                        help='输入的JSON文件路径')
    parser.add_argument('--output-folder', '-o', type=str, default='output_copy',
                        help='已有记录文件夹')
    parser.add_argument('--result', '-r', type=str, default='new_urls_traced.txt',
                        help='输出结果文件')
    args = parser.parse_args()
    
    # 配置路径
    json_file = args.json
    output_folder = args.output_folder
    result_file = args.result
    
    print("=" * 60)
    print("安全 URL 追踪工具")
    print("=" * 60)
    print(f"JSON 文件: {json_file}")
    print(f"已有记录文件夹: {output_folder}")
    print(f"输出文件: {result_file}")
    print("=" * 60)
    
    # 创建追踪器
    tracer = SafeURLTracer(json_file, output_folder, result_file)
    
    # 提取 URL
    all_urls = tracer.extract_urls_from_json()
    
    # 过滤新 URL
    new_urls = tracer.filter_new_urls(all_urls)
    
    if not new_urls:
        print("\n✓ 没有新的 URL 需要追踪！")
        return
    
    # 确认
    print(f"\n⚠️  即将追踪 {len(new_urls)} 个新的黑产 URL")
    print("这些网站可能包含恶意内容，但脚本已做安全防护：")
    print("  - 超时限制: 10秒")
    print("  - 内容大小限制: 5MB")
    print("  - SSL 验证已禁用（黑产网站常见）")
    print("  - 不执行 JavaScript")
    print("  - 连接立即关闭")
    
    # 追踪
    tracer.trace_all_urls(new_urls)


if __name__ == "__main__":
    # 禁用 SSL 警告
    try:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    except ImportError:
        pass
    
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n⚠️  用户中断")
    except Exception as e:
        print(f"\n❌ 发生错误: {e}")
        import traceback
        traceback.print_exc()
