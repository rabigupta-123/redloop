import re

f = open('src/redloop/dashboard.py', encoding='utf-8').read()
matches = re.findall(r'(<section[^>]*id=["\']([^"\']+)["\'][^>]*>)', f)
for tag, sid in matches:
    print(f"{sid:25} -> {tag}")
