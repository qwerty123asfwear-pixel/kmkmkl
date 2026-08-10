#!/usr/bin/env python3
"""
Анализатор src="" и viewid из HTML для пентеста.
Использование: python3 src_analyzer.py <html_file> [base_url]
"""
import re
import sys
import json
from urllib.parse import urljoin, urlparse
from collections import Counter


def extract_src(html):
    """Извлекает все src="..." и src='...'"""
    pattern = re.compile(
        r'''src\s*=\s*(?:"([^"]*)"|'([^']*)')''',
        re.IGNORECASE
    )
    matches = pattern.findall(html)
    return [m[0] or m[1] for m in matches]


def extract_viewid(html):
    """
    Извлекает viewid и похожие идентификаторы из разных контекстов:
    - HTML-атрибуты: viewid="...", data-viewid="...", data-view-id="..."
    - URL-параметры: ?viewid=..., &viewId=...
    - JavaScript: viewid: "...", viewId = "...", "viewid":"..."
    - JSON внутри HTML: "viewid":"..."
    """
    results = []

    # 1. HTML-атрибуты (viewid, data-viewid, data-view-id, view-id, view_id)
    attr_pattern = re.compile(
        r'''(?:data-)?view[-_]?id\s*=\s*(?:"([^"]*)"|'([^']*)')''',
        re.IGNORECASE
    )
    for m in attr_pattern.finditer(html):
        val = m.group(1) or m.group(2)
        # Контекст: ближайший тег
        start = max(0, m.start() - 100)
        tag_match = re.search(r'<(\w+)[^>]*$', html[start:m.start()])
        tag = tag_match.group(1) if tag_match else '?'
        results.append({
            'value': val,
            'type': 'attribute',
            'context': f'<{tag} ... {m.group(0)}>'
        })

    # 2. URL-параметры в любом месте HTML (в href, src, action, в JS-строках)
    url_param_pattern = re.compile(
        r'''[?&](view[-_]?id|viewId|VIEWID)=([^&"'\s<>]+)''',
        re.IGNORECASE
    )
    for m in url_param_pattern.finditer(html):
        results.append({
            'value': m.group(2),
            'type': 'url_param',
            'param_name': m.group(1),
            'context': m.group(0)
        })

    # 3. JavaScript-присваивания и объекты
    #    viewid: "value", viewId = "value", "viewid":"value"
    js_patterns = [
        # object property: viewid: "..."
        re.compile(
            r'''(?:view[-_]?id|viewId)\s*:\s*(?:"([^"]+)"|'([^']+)'|(\d+))''',
            re.IGNORECASE
        ),
        # assignment: viewid = "..."
        re.compile(
            r'''(?:view[-_]?id|viewId)\s*=\s*(?:"([^"]+)"|'([^']+)'|(\d+))''',
            re.IGNORECASE
        ),
        # JSON-style: "viewid":"..."
        re.compile(
            r'''["\']view[-_]?id["\']\s*:\s*(?:"([^"]+)"|'([^']+)'|(\d+))''',
            re.IGNORECASE
        ),
    ]
    for pat in js_patterns:
        for m in pat.finditer(html):
            val = next((g for g in m.groups() if g is not None), None)
            if val:
                # Берём немного контекста
                ctx_start = max(0, m.start() - 30)
                ctx_end = min(len(html), m.end() + 30)
                ctx = html[ctx_start:ctx_end].replace('\n', ' ').strip()
                results.append({
                    'value': val,
                    'type': 'javascript',
                    'context': f'...{ctx}...'
                })

    return results


def analyze(file_path, base_url=None):
    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
        html = f.read()

    print(f"\n{'='*70}")
    print(f"[*] Файл: {file_path}")
    print(f"[*] Размер: {len(html)} bytes")
    print(f"{'='*70}")

    # === SRC ANALYSIS ===
    sources = extract_src(html)
    print(f"\n[+] Найдено src: {len(sources)} (уникальных: {len(set(sources))})")

    categories = {'scripts': [], 'images': [], 'iframes': [], 'videos': [], 'other': []}
    for src in sources:
        low = src.lower().split('?')[0]
        if low.endswith('.js'):
            categories['scripts'].append(src)
        elif low.endswith(('.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp', '.ico', '.bmp')):
            categories['images'].append(src)
        elif any(x in low for x in ('embed', 'youtube', 'vimeo', 'player')):
            categories['iframes'].append(src)
        elif low.endswith(('.mp4', '.webm', '.ogg', '.mov')):
            categories['videos'].append(src)
        else:
            categories['other'].append(src)

    for cat, items in categories.items():
        if items:
            unique = sorted(set(items))
            print(f"\n  --- {cat.upper()} ({len(unique)}) ---")
            for s in unique:
                full = urljoin(base_url, s) if base_url else s
                print(f"    {full}")

    # Подозрительные src
    suspicious = []
    for src in set(sources):
        flags = []
        if src.startswith(('data:', 'javascript:', 'blob:')):
            flags.append('DANGEROUS_PROTOCOL')
        if src.startswith(('http://', 'https://', '//')):
            flags.append('EXTERNAL')
        if any(x in src.lower() for x in ('admin', 'debug', 'test', 'backup', 'old', 'dev', 'internal')):
            flags.append('INTERESTING_KEYWORD')
        if '..' in src:
            flags.append('PATH_TRAVERSAL')
        if flags:
            suspicious.append((flags, src))

    if suspicious:
        print(f"\n  --- ПОДОЗРИТЕЛЬНЫЕ SRC ({len(suspicious)}) ---")
        for flags, src in suspicious:
            print(f"    [{','.join(flags)}] {src}")

    # === VIEWID ANALYSIS ===
    viewids = extract_viewid(html)
    print(f"\n[+] Найдено viewid: {len(viewids)} (уникальных значений: {len(set(v['value'] for v in viewids))})")

    if viewids:
        # Группировка по типу
        by_type = {}
        for v in viewids:
            by_type.setdefault(v['type'], []).append(v)

        for vtype, items in by_type.items():
            print(f"\n  --- {vtype.upper()} ({len(items)}) ---")
            for item in items:
                print(f"    value: {item['value']}")
                print(f"    ctx:   {item['context'][:150]}")
                print()

        # Сводная таблица уникальных viewid
        print(f"\n  --- УНИКАЛЬНЫЕ VIEWID ({len(set(v['value'] for v in viewids))}) ---")
        counter = Counter(v['value'] for v in viewids)
        for val, count in counter.most_common():
            print(f"    {count:3d}x  {val}")

        # Потенциально интересные (числовые ID — кандидаты на IDOR)
        numeric_ids = [v['value'] for v in viewids if v['value'].isdigit()]
        if numeric_ids:
            print(f"\n  --- ЧИСЛОВЫЕ ID (потенциальный IDOR) ---")
            for vid in sorted(set(numeric_ids), key=int):
                print(f"    viewid={vid}")

    else:
        print("    (viewid не найден)")

    # === ДОМЕНЫ ===
    domains = Counter()
    for src in sources:
        if src.startswith(('http://', 'https://', '//')):
            try:
                parsed = urlparse(src if src.startswith('http') else 'https:' + src)
                if parsed.netloc:
                    domains[parsed.netloc] += 1
            except Exception:
                pass

    if domains:
        print(f"\n[+] ДОМЕНЫ:")
        for d, c in domains.most_common():
            print(f"    {c:3d}  {d}")

    return {'src': sources, 'viewid': viewids}


def save_json_report(all_results, output_file):
    """Сохраняет результаты в JSON для дальнейшей обработки"""
    serializable = {}
    for fname, data in all_results.items():
        serializable[fname] = {
            'src': data['src'],
            'viewid': data['viewid']
        }
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(serializable, f, indent=2, ensure_ascii=False)
    print(f"\n[+] JSON-отчёт сохранён: {output_file}")


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <html_file_or_dir> [base_url] [--json report.json]")
        print(f"Examples:")
        print(f"  {sys.argv[0]} page.html https://target.com/")
        print(f"  {sys.argv[0]} pages/ https://target.com/ --json report.json")
        sys.exit(1)

    target = sys.argv[1]
    base_url = None
    json_output = None

    # Парсим опциональные аргументы
    args = sys.argv[2:]
    positional = []
    i = 0
    while i < len(args):
        if args[i] == '--json' and i + 1 < len(args):
            json_output = args[i + 1]
            i += 2
        else:
            positional.append(args[i])
            i += 1

    if positional:
        base_url = positional[0]

    import os
    all_results = {}

    if os.path.isdir(target):
        # Массовый анализ папки
        for fname in sorted(os.listdir(target)):
            if fname.endswith(('.html', '.htm', '.txt')):
                fpath = os.path.join(target, fname)
                try:
                    result = analyze(fpath, base_url)
                    all_results[fpath] = result
                except Exception as e:
                    print(f"[!] Error processing {fpath}: {e}")
    else:
        result = analyze(target, base_url)
        all_results[target] = result

    if json_output:
        save_json_report(all_results, json_output)
