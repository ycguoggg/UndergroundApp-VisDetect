import re
import ahocorasick 
import os 

class ContentFilter():
    def __init__(self, content):
        self.wds_dir = 'sensitive_wds' 
        self.sensitive_words_dict = {} 
        for txt in os.listdir(self.wds_dir):  
            category = os.path.splitext(txt)[0]  
            self.sensitive_words_dict[category] = [] 
            with open(os.path.join(self.wds_dir, txt), 'r', encoding='utf-8') as f: 
                lines = f.readlines()  
            for line in lines: 
                self.sensitive_words_dict[category].append(line.strip())  
        self.automaton = self.init_automaton()
        self.content = content
    
    def init_automaton(self): 
        automaton = ahocorasick.Automaton() 
        for category, words in self.sensitive_words_dict.items():  
            for word in words: 
                automaton.add_word(word,  (category, word)) 
        automaton.make_automaton()  
        return automaton
    
    def find_sensitive_words(self): 
        category_wds = {} 
        for end_index, (category, original_value) in self.automaton.iter(self.content):  
            start_index = end_index - len(original_value) + 1 
            if category not in category_wds: 
                category_wds[category] = []
            category_wds[category].append(original_value) 
        return category_wds
        
    def detect(self): 
        category_wds = self.find_sensitive_words() 
        if category_wds: 
            return category_wds
        else:
            return None 
        


if __name__ == '__main__':
    content = '我要约你一起聊天，性感女神直播，赌博网站下载，等你来玩doWnClick'
    cf = ContentFilter(content)
    print(cf.detect())