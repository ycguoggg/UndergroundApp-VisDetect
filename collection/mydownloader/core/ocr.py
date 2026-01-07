import cv2
from paddleocr import PaddleOCR
from paddleocr.ppocr.utils.logging import get_logger
import logging
import numpy as np

def split_image(img, max_height):
    """ 横向切割图像，避免超出最大高度限制 """
    height, width = img.shape[:2]
    blocks = []
    
    # 每次切割的高度不超过 max_height
    for i in range(0, height, max_height):
        block = img[i:i + max_height, :]  # 保留所有列，只切割行
        blocks.append(block)
    
    return blocks

def get_size(image_path):
    img = cv2.imread(image_path)
    height, width = img.shape[:2]
    return height, width

def page_ocr(image_path):
    img = cv2.imread(image_path)
    max_height = 5000
    down_words = ['下载', '安装', '线路', 'download', 'app', 'android', 'ios', 'iphone']
    height, width = img.shape[:2]
    blocks = split_image(img, max_height)
    ocr = PaddleOCR(lang = 'ch')
    results = []
    tables = []
    for i, block in enumerate(blocks):
        try:
            result = ocr.ocr(block, slice = {'horizontal_stride': 800, 'vertical_stride': 500, 'merge_x_thres': 80, 'merge_y_thres': 50})
        except:
            result = None
        if result is None:
            continue
        for line in result:
            if line is None:
                continue
            for item in line:
                if any (word in item[1][0].lower() for word in down_words):
                    for pos in item[0]:
                        pos[1] += i * max_height
                    tables.append(item[0])
    return tables

if __name__ == '__main__':
    import sys
    if len(sys.argv) > 1:
        image_path = sys.argv[1]
    else:
        image_path = "test.png"
    tables = page_ocr(image_path)
    print(tables)