import logging
from logging.handlers import RotatingFileHandler
from paddleocr.ppocr.utils.logging import get_logger

def configure_logger():
    ocr_logger = get_logger()
    ocr_logger.setLevel(logging.ERROR)
    
    logger = logging.getLogger()
    logger.setLevel(logging.ERROR)
    
    formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
    
    file_handler = RotatingFileHandler(
        'exception_log.log',
        maxBytes=10*1024*1024,
        backupCount=5
    )
    file_handler.setFormatter(formatter)
    
    logger.addHandler(file_handler)
    return logger