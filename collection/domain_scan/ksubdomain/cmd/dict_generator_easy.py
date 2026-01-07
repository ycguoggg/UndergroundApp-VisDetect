fp = open('dict.txt', 'w', encoding='utf-8')
for i in range(100):
    num_str = f'{i:02d}'
    fp.write(num_str + '\n')
fp.close()
    