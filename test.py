import re

def extract_src(html):
    """Извлекает все значения src="..." из HTML"""
    pattern = r'src\s*=\s*["\']([^"\']+)["\']'
    return re.findall(pattern, html, re.IGNORECASE)

# Пример использования
html = '''
<html>
<body>
    <img src="https://example.com/logo.png">
    <script src="/js/app.js"></script>
    <iframe src='https://youtube.com/embed/123'></iframe>
    <video src="video.mp4" poster="thumb.jpg"></video>
    <img SRC="UPPER.PNG">
</body>
</html>
'''

sources = extract_src(html)
for s in sources:
    print(s)
