#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
安全的 URL 追踪工具 - 多线程版本
用于追踪黑产网站的跳转记录，使用 100 个线程并发请求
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
except ImportError:
    print("错误: 需要安装 requests 库")
    print("请运行: pip install requests")
    exit(1)

try:
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except ImportError:
    pass  # urllib3 是可选的，仅用于禁用 SSL 警告


class SafeURLTracer:
    """安全的 URL 追踪器 (多线程版本)"""
    
    # 安全配置
    TIMEOUT = 10  # 超时时间（秒）
    MAX_REDIRECTS = 10  # 最大跳转次数
    MAX_CONTENT_LENGTH = 5 * 1024 * 1024  # 最大内容长度: 5MB
    VERIFY_SSL = False  # 黑产网站通常 SSL 证书有问题
    NUM_THREADS = 100  # 线程数
    
    def __init__(self, json_file: str, output_folder: str, output_file: str):
        self.json_file = Path(json_file)
        self.output_folder = Path(output_folder)
        self.output_file = Path(output_file)
        self.existing_urls: Set[str] = set()
        
        # 线程安全的文件写入锁和计数器锁
        self.file_lock = Lock()
        self.counter_lock = Lock()
        self.success_count = 0
        self.error_count = 0
        self.processed_count = 0
    
    def _create_session(self) -> requests.Session:
        """为每个线程创建独立的 session (线程安全)"""
        session = requests.Session()
        session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Connection': 'close',  # 重要: 避免保持连接
        })
        session.max_redirects = self.MAX_REDIRECTS
        return session
    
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
        
        return urls
    
    def filter_new_urls(self, all_urls: List[str]) -> List[str]:
        """过滤出新的 URL（不在已存在列表中）"""
        new_urls = []
        
        for url in all_urls:
            # 标准化 URL
            normalized_url = url if url.startswith('http') else f'http://{url}'
            
            if normalized_url not in self.existing_urls:
                new_urls.append(url)
        
        return new_urls
    
    def resolve_dns(self, domain: str) -> Optional[str]:
        """解析域名的 IP 地址"""
        try:
            # 使用 socket 获取 A 记录
            ip = socket.gethostbyname(domain)
            return ip
        except socket.gaierror:
            return None
        except Exception:
            return None
    
    def calculate_simhash(self, content: bytes) -> str:
        """计算内容的 simhash (简化版: 使用 MD5)"""
        md5 = hashlib.md5(content).digest()
        # 转换为二进制字符串
        binary = ''.join(format(byte, '08b') for byte in md5)
        return binary[:64]  # 取前64位
    
    def trace_url(self, url: str, session: requests.Session) -> Dict:
        """
        安全地追踪一个 URL (线程安全版本)
        返回: {
            'url': 原始 URL,
            'redirect_chain': 跳转链,
            'final_url': 最终 URL,
            'final_ip': 最终 IP,
            'simhash': 内容的 simhash,
            'content_length': 内容长度,
            'error': 错误信息 (如果有)
        }
        """
        result = {
            'url': url,
            'redirect_chain': [],
            'final_url': url,
            'final_ip': None,
            'simhash': None,
            'content_length': 0,
            'error': None
        }
        
        try:
            # 标准化 URL
            if not url.startswith(('http://', 'https://')):
                url = f'http://{url}'
            
            # 发送请求 (使用线程独立的 session)
            response = session.get(
                url,
                timeout=self.TIMEOUT,
                allow_redirects=True,
                verify=self.VERIFY_SSL,
                stream=True  # 流式下载，避免一次性加载大文件
            )
            
            # 记录跳转链
            if response.history:
                result['redirect_chain'] = [r.url for r in response.history]
            result['final_url'] = response.url
            
            # 获取最终域名的 IP
            final_domain = urlparse(response.url).netloc
            if ':' in final_domain:
                final_domain = final_domain.split(':')[0]
            result['final_ip'] = self.resolve_dns(final_domain)
            
            # 读取内容 (限制大小)
            content = b''
            downloaded = 0
            for chunk in response.iter_content(chunk_size=8192):
                if chunk:
                    content += chunk
                    downloaded += len(chunk)
                    if downloaded > self.MAX_CONTENT_LENGTH:
                        break
            
            result['content_length'] = len(content)
            
            # 计算 simhash
            if content:
                result['simhash'] = self.calculate_simhash(content)
            
            response.close()
            
        except requests.exceptions.Timeout:
            result['error'] = 'Timeout'
        except requests.exceptions.TooManyRedirects:
            result['error'] = 'TooManyRedirects'
        except requests.exceptions.SSLError as e:
            result['error'] = f'SSLError: {str(e)[:50]}'
        except requests.exceptions.ConnectionError as e:
            result['error'] = f'ConnectionError: {str(e)[:50]}'
        except Exception as e:
            result['error'] = f'Error: {str(e)[:50]}'
        
        return result
    
    def format_result(self, result: Dict) -> str:
        """
        格式化输出结果，匹配现有文件格式
        格式: domain => IP => simhash:binary, length: bytes
        """
        if result['error']:
            return f"{result['url']} => ERROR: {result['error']}"
        
        # 提取原始域名
        original_domain = result['url']
        if '://' in original_domain:
            original_domain = urlparse(original_domain).netloc
        
        # 构建跳转链
        if result['redirect_chain']:
            # 提取中间域名
            chain_domains = []
            for redirect_url in result['redirect_chain']:
                domain = urlparse(redirect_url).netloc
                chain_domains.append(domain)
            
            # 最终域名
            final_domain = urlparse(result['final_url']).netloc
            
            # 格式: domain => domain1 => domain2 => final_domain => IP => simhash, length
            chain_str = ' => '.join([original_domain] + chain_domains + [final_domain])
        else:
            # 无跳转
            final_domain = urlparse(result['final_url']).netloc
            chain_str = f"{original_domain} => {final_domain}"
        
        # IP
        ip = result['final_ip'] or 'N/A'
        
        # simhash 和长度
        simhash = result['simhash'] or 'N/A'
        length = result['content_length']
        
        return f"{chain_str} => {ip} => simhash:{simhash}, length: {length}"
    
    def _process_url(self, url: str, idx: int, total: int) -> tuple:
        """处理单个 URL (线程工作函数)"""
        session = self._create_session()
        result = self.trace_url(url, session)
        formatted = self.format_result(result)
        
        # 线程安全地写入文件
        with self.file_lock:
            with open(self.output_file, 'a', encoding='utf-8') as f:
                f.write(formatted + '\n')
        
        # 线程安全地更新计数器
        with self.counter_lock:
            self.processed_count += 1
            if result['error']:
                self.error_count += 1
            else:
                self.success_count += 1
            
            # 每 10 个 URL 打印一次进度
            if self.processed_count % 10 == 0 or self.processed_count == total:
                elapsed = time.time() - self.start_time
                speed = self.processed_count / elapsed if elapsed > 0 else 0
                print(f"[{self.processed_count}/{total}] 进度: {self.processed_count/total*100:.1f}% | "
                      f"成功: {self.success_count} | 失败: {self.error_count} | "
                      f"速度: {speed:.1f} URL/秒")
        
        session.close()
        return (result, formatted)
    
    def run(self):
        """运行追踪任务 (多线程版本)"""
        print("=" * 60)
        print("安全 URL 追踪工具 (多线程版本)")
        print("=" * 60)
        print(f"JSON 文件: {self.json_file.absolute()}")
        print(f"已有记录文件夹: {self.output_folder.absolute()}")
        print(f"输出文件: {self.output_file.absolute()}")
        print(f"线程数: {self.NUM_THREADS}")
        print("=" * 60)
        
        # 1. 加载已存在的 URL
        self.existing_urls = self._load_existing_urls()
        print(f"✓ 已加载 {len(self.existing_urls)} 个已存在的 URL\n")
        
        # 2. 提取所有 URL
        all_urls = self.extract_urls_from_json()
        print(f"✓ 从 JSON 中提取了 {len(all_urls)} 个 URL")
        
        # 3. 过滤出新的 URL
        new_urls = self.filter_new_urls(all_urls)
        print(f"✓ 发现 {len(new_urls)} 个新 URL 需要追踪\n")
        
        if not new_urls:
            print("没有新的 URL 需要追踪!")
            return
        
        # 4. 安全警告
        print("⚠️  即将追踪 {} 个新的黑产 URL".format(len(new_urls)))
        print("这些网站可能包含恶意内容，但脚本已做安全防护：")
        print(f"  - 超时限制: {self.TIMEOUT}秒")
        print(f"  - 内容大小限制: {self.MAX_CONTENT_LENGTH // (1024*1024)}MB")
        print(f"  - SSL 验证已禁用（黑产网站常见）")
        print(f"  - 不执行 JavaScript")
        print(f"  - 连接立即关闭")
        print(f"  - 并发线程数: {self.NUM_THREADS}\n")
        
        # 5. 清空输出文件
        with open(self.output_file, 'w', encoding='utf-8') as f:
            pass
        
        # 6. 使用线程池并发追踪
        print(f"开始追踪 {len(new_urls)} 个新 URL...")
        print("=" * 60 + "\n")
        
        self.start_time = time.time()
        
        with ThreadPoolExecutor(max_workers=self.NUM_THREADS) as executor:
            # 提交所有任务
            futures = {
                executor.submit(self._process_url, url, idx, len(new_urls)): url 
                for idx, url in enumerate(new_urls, 1)
            }
            
            # 等待所有任务完成
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception as e:
                    url = futures[future]
                    with self.counter_lock:
                        self.error_count += 1
                        print(f"处理 {url} 时发生异常: {e}")
        
        # 7. 统计
        elapsed = time.time() - self.start_time
        print("\n" + "=" * 60)
        print(f"✓ 追踪完成!")
        print(f"  - 总数: {len(new_urls)}")
        print(f"  - 成功: {self.success_count}")
        print(f"  - 失败: {self.error_count}")
        print(f"  - 耗时: {elapsed:.1f} 秒 ({elapsed/60:.1f} 分钟)")
        print(f"  - 平均速度: {len(new_urls)/elapsed:.1f} URL/秒")
        print(f"  - 结果已保存到: {self.output_file.absolute()}")
        print("=" * 60)


def main():
    """主函数"""
    # 配置文件路径
    current_dir = Path(__file__).parent
    json_file = current_dir / 'final.json'
    output_folder = current_dir / 'output_copy'
    output_file = current_dir / 'new_urls_traced.txt'
    
    # 创建追踪器并运行
    tracer = SafeURLTracer(
        json_file=str(json_file),
        output_folder=str(output_folder),
        output_file=str(output_file)
    )
    
    tracer.run()


if __name__ == '__main__':
    main()
