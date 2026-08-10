import re
import sys
from collections import Counter

def analyze_src(file_path):
    """Анализ всех src из сохранённого HTML-файла (например, из Burp)"""
    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
        html = f.read()
    
    # Все src (двойные и одинарные кавычки, с пробелами вокруг =)
    pattern = r'src\s*=\s*(?:"([^"]*)"|\'([^\']*)\')'
    matches = re.findall(pattern, html, re.IGNORECASE)
    
    # re.findall с группами возвращает кортежи — берём непустое значение
    sources = [m[0] or m[1] for m in matches]
    
    print(f"[*] Найдено src: {len(sources)}")
    print(f"[*] Уникальных: {len(set(sources))}\n")
    
    # Группировка по типу
    categories = {
        'scripts': [],
        'images': [],
        'iframes': [],
        'videos': [],
        'other': []
    }
    
    for src in sources:
        low = src.lower()
        if low.endswith(('.js',)):
            categories['scripts'].append(src)
        elif low.endswith(('.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp', '.ico')):
            categories['images'].append(src)
        elif 'embed' in low or 'youtube' in low or 'vimeo' in low:
            categories['iframes'].append(src)
        elif low.endswith(('.mp4', '.webm', '.ogg')):
            categories['videos'].append(src)
        else:
            categories['other'].append(src)
    
    for cat, items in categories.items():
        if items:
            print(f"\n=== {cat.upper()} ({len(items)}) ===")
            for s in sorted(set(items)):
                print(f"  {s}")
    
    # Подозрительные src (data:, javascript:, внешние домены)
    print("\n=== ПОДОЗРИТЕЛЬНЫЕ ===")
    for src in sources:
        if src.startswith(('data:', 'javascript:', 'blob:')):
            print(f"  [!] {src[:100]}")
        elif src.startswith(('http://', 'https://', '//')):
            print(f"  [EXT] {src}")

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <html_file>")
        sys.exit(1)
    analyze_src(sys.argv[1])
