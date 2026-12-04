from redloop.workbench import legacy_workbench

template = legacy_workbench._HTML_TEMPLATE
lines = template.splitlines()

targets = [
    "web metadata check",
    "Static hash",
    "audit evidence summary",
    "not detections or siem correlation",
]

for t in targets:
    for i, line in enumerate(lines):
        if t.lower() in line.lower():
            start = max(0, i - 10)
            end = min(len(lines), i + 15)
            print(f"=== Found '{t}' at line {i} ===")
            print("\n".join(lines[start:end]))
            print("="*40)
            break
