with open('src/redloop/dashboard.py', encoding='utf-8') as f:
    for i, line in enumerate(f):
        if 'audit evidence summary' in line:
            print(f"Line {i+1}: {line.strip()}")
