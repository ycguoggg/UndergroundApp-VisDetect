import cv2
from pyzbar.pyzbar import decode
import os

def identify_qrcode(img_path):
    # 读取图片
    img = cv2.imread(img_path)

    # 转换为灰度图像
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)

    # 识别二维码
    decoded = decode(gray)

    # 打印结果
    return [d.data.decode() for d in decoded]