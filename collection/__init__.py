# -*- coding: utf-8 -*-
"""
Underground App Collection Module
================================

收集模块 - 用于从社交媒体发现并收集黑产应用

核心组件:
---------
1. domain_scan/
   - ksubdomain: 子域名爆破工具 (Go语言)
   - domain_filter.py: 域名内容过滤与分类
   - content_filter.py: 页面内容关键词匹配
   - simhash.py: 页面相似度去重
   - sort.py: 结果排序与分组
   - trace_new_urls.py: URL跳转追踪
   - auto.py: 自动化流水线入口

2. mydownloader/
   - 基于Playwright的自动化APK下载器
   - 支持OCR识别下载按钮
   - 支持二维码识别
   - 自动处理页面跳转和弹窗

3. batch_nslookup.py
   - DNS批量解析工具
   - 多线程并发查询

收集流程:
---------
Social Media URLs
       ↓
ksubdomain (子域名爆破)
       ↓
domain_filter (内容过滤)
       ↓
simhash (页面去重)
       ↓
sort (结果分组)
       ↓
trace_new_urls (跳转追踪)
       ↓
mydownloader (APK下载)

Usage:
------
# 1. 子域名扫描 (需要先编译ksubdomain)
cd collection/domain_scan/ksubdomain/cmd
go build -o ksubdomain

# 2. 运行自动化流水线
cd collection/domain_scan
python auto.py

# 3. APK下载
cd collection/mydownloader
python main.py
"""

# 导入子模块
from . import domain_scan
from . import mydownloader
