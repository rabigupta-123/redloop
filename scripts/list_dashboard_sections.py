import re

f = open('src/redloop/dashboard.py', encoding='utf-8').read()
sections = re.findall(r'<section[^>]*id=["\']([^"\']+)["\']', f)
print(f"Sections in dashboard.py ({len(sections)}): {sections}")
