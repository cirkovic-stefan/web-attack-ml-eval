import asyncio, pathlib
import sys; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "common"))
from paths import OUT
blocks=[
("D0","Loading",["10 public sources in 5 groups","one loader per source","provenance kept: source, original label, record ID","5 target classes"],"13.51 M","",False,None),
("D0S","Source screening",["benign sources: OWASP CRS PL1 filter (Zaker, ToN-IoT)","ToN-IoT attacks: payload-presence rule","OpenAppSec: not screened (held-out source)"],"13.35 M","−166,374",False,"frozen CRS decisions<br>(SHA-256)"),
("D1","Extraction &amp; normalization",["payload from query, fragment or non-word path segments","≤ 5 strict URL-decoding passes","char-code probes removed","same rules for all sources"],"11.41 M","−1,933,102",False,None),
("D2","Exact deduplication",["key: lower-case text, collapsed whitespace (MD5)","within, then across sources","deterministic representative","near-duplicates are kept"],"2.25 M","−9,166,137",False,None),
("D2-CC","Extension",["D2 + Common Crawl benign URLs","same CRS filter, extraction and deduplication against D2","only the benign class grows"],"2.54 M","+295,663 vs. D2",True,"Common Crawl sample<br>(457,743 URLs)"),
]
def blk(v,t,lines,n,dl,cc,inp):
    li="".join(f"<li>{l}</li>" for l in lines)
    top=f'<div class="inp">{inp}<div class="dn"></div></div>' if inp else '<div class="inp"></div>'
    return f'''<div class="col">{top}<div class="b{' cc' if cc else ''}"><div class="h"><span class="v">{v}</span><span class="t">{t}</span></div>
<ul>{li}</ul><div class="f"><span class="n">{n}</span><span class="d">{dl}</span></div></div></div>'''
arrow='<div class="ar"><svg width="22" height="14" viewBox="0 0 22 14"><path d="M0 7 H16" stroke="#475569" stroke-width="1.6"/><path d="M14 2 L21 7 L14 12 z" fill="#475569"/></svg></div>'
body=arrow.join(blk(*b) for b in blocks)
html=f'''<!doctype html><html><head><meta charset="utf-8"><style>
*{{box-sizing:border-box;margin:0;padding:0}}body{{background:#fff;font-family:Inter,sans-serif;color:#0f172a}}
#fig{{width:1120px;padding:10px 6px 8px;background:#fff}}
.row{{display:flex;align-items:stretch}}
.col{{flex:1;display:flex;flex-direction:column}}
.inp{{height:46px;font-size:12.5px;color:#64748b;text-align:center;line-height:1.2;display:flex;flex-direction:column;align-items:center;justify-content:flex-end}}
.dn{{width:0;height:12px;border-left:1.6px solid #475569;position:relative;margin-top:2px}}
.dn:after{{content:"";position:absolute;left:-5.5px;bottom:-6px;border-left:4.6px solid transparent;border-right:4.6px solid transparent;border-top:7px solid #475569}}
.b{{flex:1;border:1.3px solid #94a3b8;border-radius:6px;display:flex;flex-direction:column;margin-top:6px}}
.b.cc{{border-style:dashed;border-color:#0f6b51}}
.h{{background:#1e3a5f;color:#fff;padding:6px 9px;border-radius:5px 5px 0 0;display:flex;align-items:center;gap:8px;min-height:48px}}
.b.cc .h{{background:#0f6b51}}
.v{{font-weight:800;font-size:15px;white-space:nowrap}}.t{{font-size:13px;font-weight:600}}
ul{{list-style:none;padding:8px 9px 6px;flex:1}}
li{{font-size:12.6px;line-height:1.32;margin-bottom:5px;padding-left:10px;position:relative;color:#1e293b}}
li:before{{content:"";position:absolute;left:0;top:7px;width:4px;height:4px;border-radius:50%;background:#64748b}}
.f{{border-top:1px solid #e2e8f0;padding:6px 9px;display:flex;justify-content:space-between;align-items:baseline}}
.n{{font-weight:800;font-size:15px;font-variant-numeric:tabular-nums}}.d{{font-size:12.5px;color:#64748b;font-variant-numeric:tabular-nums}}
.ar{{width:24px;display:flex;align-items:center;justify-content:center;padding-top:52px}}
.note{{margin-top:9px;font-size:12.5px;color:#334155;text-align:center}}
</style></head><body><div id="fig"><div class="row">{body}</div>
<div class="note">Each version is frozen (Parquet + SHA-256 manifest) and differs from the previous one by a single operation. Counts: records with non-empty text; Δ: change from the previous version.</div></div></body></html>'''
(OUT/"f2_blocks.html").write_text(html,encoding="utf8")
async def main():
    from playwright.async_api import async_playwright
    async with async_playwright() as p:
        b=await p.chromium.launch(); pg=await b.new_page(device_scale_factor=3,viewport={"width":1180,"height":700})
        await pg.goto(f"file://{OUT/'f2_blocks.html'}"); await pg.wait_for_timeout(300)
        el=await pg.query_selector("#fig"); bb=await el.bounding_box()
        await el.screenshot(path=str(OUT/"fig2_pipeline_blocks.png"))
        await pg.pdf(path=str(OUT/"fig2_pipeline_blocks.pdf"),width=f"{bb['width']}px",height=f"{bb['height']+2}px",print_background=True,margin={"top":"0","bottom":"0","left":"0","right":"0"},page_ranges="1")
        await b.close()
asyncio.run(main())
