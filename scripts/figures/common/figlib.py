import re, pathlib, asyncio
from paths import ICONS as ICON_DIR

def ic(name, size=22, color="currentColor", sw=2.0, cls="ic"):
    s = (ICON_DIR / f"{name}.svg").read_text()
    s = re.sub(r"<!--.*?-->", "", s, flags=re.S)
    s = re.sub(r'width="24"', f'width="{size}"', s, count=1)
    s = re.sub(r'height="24"', f'height="{size}"', s, count=1)
    s = s.replace('stroke="currentColor"', f'stroke="{color}"')
    s = re.sub(r'stroke-width="2"', f'stroke-width="{sw}"', s)
    s = s.replace('class="lucide', f'class="{cls} lucide')
    return s.strip()

BASE_CSS = """
*{box-sizing:border-box;margin:0;padding:0}
body{background:#fff;font-family:'Inter',sans-serif;color:#0f172a;-webkit-font-smoothing:antialiased}
#fig{background:#fff;padding:28px}
.ic{display:inline-block;vertical-align:middle;flex:none}
.mono{font-family:'DejaVu Sans Mono',monospace}
.b{font-weight:700}.sb{font-weight:600}.m{font-weight:500}
.muted{color:#64748b}
:root{
 --ink:#0f172a;--ink2:#334155;--mut:#64748b;--line:#e2e8f0;--panel:#f8fafc;
 --ben:#0f8a68;--benbg:#e6f5ef;--att:#d1343b;--attbg:#fdeced;
 --crs:#b45309;--crsbg:#fdf3e3;--pip:#1d5fd6;--pipbg:#eaf1fe;--ev:#5b3fcf;--evbg:#efebfc;
 --oas:#9a5b00;--oasbg:#fff6e0;
 --xss:#2a78d6;--sqli:#eb6834;--pt:#6250d6;--cmd:#eda100;--bgn:#9aa5b4;
}
"""

def page(body, css="", width=1400):
    return f"""<!doctype html><html><head><meta charset="utf-8"><style>{BASE_CSS}
#fig{{width:{width}px}}
{css}</style></head><body><div id="fig">{body}</div></body></html>"""

async def _render(html_path, png_path, scale=3):
    from playwright.async_api import async_playwright
    async with async_playwright() as p:
        b = await p.chromium.launch()
        pg = await b.new_page(device_scale_factor=scale, viewport={"width": 1600, "height": 1200})
        await pg.goto(f"file://{html_path}")
        await pg.wait_for_timeout(300)
        el = await pg.query_selector("#fig")
        await el.screenshot(path=png_path)
        await b.close()

def render(html, name, scale=3):
    from paths import OUT as out
    hp = out / f"{name}.html"; hp.write_text(html, encoding="utf8")
    pp = out / f"{name}.png"
    asyncio.run(_render(str(hp), str(pp), scale))
    return str(pp)
