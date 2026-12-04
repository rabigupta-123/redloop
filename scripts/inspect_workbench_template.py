import re
from redloop.workbench import legacy_workbench, _WORKBENCH_SCRIPT, WORKBENCH_SCRIPT_CSP_HASH

template = legacy_workbench._HTML_TEMPLATE

print(f"Template length: {len(template)}")
sections = re.findall(r'<section[^>]*id=["\']([^"\']+)["\']', template)
print(f"Sections found ({len(sections)}): {sections}")

tags_with_id = re.findall(r'id=["\']([^"\']+)["\']', template)
print(f"Total IDs: {len(tags_with_id)}")

# Search for the strings required by tests
tests_strings = [
    "web metadata check",
    "Static hash",
    "audit evidence summary",
    "not detections or siem correlation",
]
for s in tests_strings:
    found = s.lower() in template.lower()
    print(f"Required string '{s}': {found}")

# Check what API endpoints legacy_workbench template calls
apis = set(re.findall(r'fetch\(["\']([^"\']+)["\']', template))
print(f"API fetch calls in template ({len(apis)}): {sorted(list(apis))}")

apis_script = set(re.findall(r'fetch\(["\']([^"\']+)["\']', _WORKBENCH_SCRIPT))
print(f"API fetch calls in _WORKBENCH_SCRIPT ({len(apis_script)}): {sorted(list(apis_script))}")
