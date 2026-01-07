#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
自动化收集流水线 - Domain Collection Pipeline

流程:
1. ksubdomain 子域名爆破
2. domain_filter 内容过滤
3. sort 结果排序分组

Usage:
    python auto.py --domain com --prefix prefix_dict/a000.txt
    python auto.py --domains-file top_domains.txt --prefix prefix_dict/a000.txt
"""

import os
import sys
import subprocess
import shutil
import argparse
from pathlib import Path

# 获取当前目录
SCRIPT_DIR = Path(__file__).parent.absolute()


def run_ksubdomain(top_domain: str, prefix_file: str, 
                   ksubdomain_path: str, output_path: str) -> bool:
    """
    运行ksubdomain子域名爆破
    
    Args:
        top_domain: 顶级域名 (如 com, net)
        prefix_file: 前缀字典文件路径
        ksubdomain_path: ksubdomain可执行文件路径
        output_path: 输出文件路径
    
    Returns:
        是否成功
    """
    ksubdomain_cmd = [
        ksubdomain_path, 
        '-d', top_domain,
        '-f', prefix_file,
        '-o', output_path
    ]
    
    try:
        print(f"[*] 运行子域名扫描: {top_domain}")
        print(f"    命令: {' '.join(ksubdomain_cmd)}")
        result = subprocess.run(ksubdomain_cmd, check=True)
        print(f"[+] 子域名扫描完成，结果保存到 {output_path}")
        return True
    except subprocess.CalledProcessError as e:
        print(f"[-] 执行 ksubdomain 时出错: {e}")
        return False
    except FileNotFoundError:
        print(f"[-] 找不到 ksubdomain 可执行文件: {ksubdomain_path}")
        print("    请先编译: cd ksubdomain/cmd && go build -o ksubdomain")
        return False


def run_content_filter(input_file: str, output_dir: str) -> str:
    """
    运行域名内容过滤
    
    Args:
        input_file: 输入文件(ksubdomain输出)
        output_dir: 输出目录
    
    Returns:
        输出文件路径
    """
    from domain_filter import run_domain_filter
    
    filename = os.path.basename(input_file)
    output_file = os.path.join(output_dir, f"filtered_{filename}")
    
    print(f"[*] 运行内容过滤: {filename}")
    
    # 复制到domain_dict目录
    domain_dict_dir = SCRIPT_DIR / "domain_dict"
    domain_dict_dir.mkdir(exist_ok=True)
    shutil.copy(input_file, domain_dict_dir / filename)
    
    # 确保output目录存在
    output_path = SCRIPT_DIR / "output"
    output_path.mkdir(exist_ok=True)
    
    # 运行过滤
    run_domain_filter(filename)
    
    print(f"[+] 内容过滤完成")
    return str(output_path / f"filtered_{filename}")


def run_sort(input_file: str, output_file: str):
    """
    运行结果排序分组
    
    Args:
        input_file: 过滤后的文件
        output_file: 排序后的输出文件
    """
    from sort import sort_output
    
    print(f"[*] 运行结果排序...")
    sort_output(input_file, output_file)
    print(f"[+] 排序完成: {output_file}")


def process_single_domain(top_domain: str, prefix_file: str,
                          ksubdomain_path: str, output_base_dir: str):
    """
    处理单个顶级域名的完整流程
    
    Args:
        top_domain: 顶级域名
        prefix_file: 前缀字典
        ksubdomain_path: ksubdomain路径
        output_base_dir: 输出基目录
    """
    prefix_name = Path(prefix_file).stem
    
    # 创建输出目录
    ksubdomain_output_dir = Path(output_base_dir) / "ksubdomain_output"
    filtered_output_dir = Path(output_base_dir) / "filtered_output"
    sorted_output_dir = Path(output_base_dir) / "sorted_output"
    
    for d in [ksubdomain_output_dir, filtered_output_dir, sorted_output_dir]:
        d.mkdir(parents=True, exist_ok=True)
    
    # 文件路径
    ksubdomain_output = ksubdomain_output_dir / f"{prefix_name}_{top_domain}.txt"
    filtered_output = filtered_output_dir / f"filtered_{prefix_name}_{top_domain}.txt"
    sorted_output = sorted_output_dir / f"filtered_{prefix_name}_{top_domain}.txt"
    
    # 1. 子域名扫描
    if not run_ksubdomain(top_domain, prefix_file, ksubdomain_path, str(ksubdomain_output)):
        return False
    
    # 2. 内容过滤
    filtered_file = run_content_filter(str(ksubdomain_output), str(filtered_output_dir))
    
    # 3. 排序分组
    run_sort(filtered_file, str(sorted_output))
    
    print(f"[+] 域名 {top_domain} 处理完成!\n")
    return True


def main():
    parser = argparse.ArgumentParser(
        description="自动化域名收集流水线",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  # 处理单个域名
  python auto.py --domain com --prefix prefix_dict/a000.txt

  # 从文件批量处理
  python auto.py --domains-file top_domains.txt --prefix prefix_dict/a000.txt
  
  # 指定ksubdomain路径
  python auto.py --domain net --prefix a000.txt --ksubdomain ./ksubdomain/cmd/ksubdomain
        """
    )
    
    parser.add_argument('--domain', '-d', type=str,
                        help='单个顶级域名 (如 com, net, org)')
    parser.add_argument('--domains-file', '-f', type=str,
                        help='顶级域名列表文件 (每行一个)')
    parser.add_argument('--prefix', '-p', type=str, required=True,
                        help='前缀字典文件路径')
    parser.add_argument('--ksubdomain', '-k', type=str,
                        default=str(SCRIPT_DIR / "ksubdomain/cmd/ksubdomain"),
                        help='ksubdomain可执行文件路径')
    parser.add_argument('--output', '-o', type=str,
                        default=str(SCRIPT_DIR / "output"),
                        help='输出目录')
    
    args = parser.parse_args()
    
    # 获取要处理的域名列表
    top_domains = []
    
    if args.domain:
        top_domains = [args.domain]
    elif args.domains_file:
        with open(args.domains_file, 'r', encoding='utf-8') as f:
            top_domains = [line.strip() for line in f if line.strip()]
    else:
        parser.error("必须指定 --domain 或 --domains-file")
    
    print(f"[*] 待处理域名: {len(top_domains)} 个")
    print(f"[*] 前缀字典: {args.prefix}")
    print(f"[*] ksubdomain: {args.ksubdomain}")
    print(f"[*] 输出目录: {args.output}")
    print("=" * 60)
    
    # 处理每个域名
    success_count = 0
    for domain in top_domains:
        if process_single_domain(domain, args.prefix, args.ksubdomain, args.output):
            success_count += 1
    
    print("=" * 60)
    print(f"[+] 完成! 成功: {success_count}/{len(top_domains)}")


if __name__ == '__main__':
    main()
