import re
path = r'c:\Users\HP\Desktop\Server\templates\dashboard.html'
with open(path, 'r', encoding='utf-8') as f:
    c = f.read()

c = re.sub(
    r"\{\{\s*url_for\('dashboard',\s*folder=([^\}]+)\)\s*\}\}",
    r"{{ url_for('dashboard') }}?folder={{ \1 }}",
    c
)

c = re.sub(
    r"\{\{\s*url_for\('serve_cached_preview',\s*filename=([^,]+),\s*ext=([^\}]+)\)\s*\}\}",
    r"{{ url_for('serve_cached_preview', filename=\1) }}?ext={{ \2 }}",
    c
)

with open(path, 'w', encoding='utf-8') as f:
    f.write(c)

print("dashboard.html fixed")
