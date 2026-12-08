import sys, asyncio, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "common"))
from figlib import ic

from paths import OUT

def src(icon, color, title, lines, tag=""):
    return f'''<div class="card src" style="--c:{color}" data-k="src">
  <div class="tile">{ic(icon, 22, color, 2)}</div>
  <div><div class="ttl">{title}{tag}</div><div class="sub">{lines}</div></div></div>'''

def lane(icon, color, title, body):
    return f'''<div class="lane" style="--c:{color}"><div class="lh">{ic(icon, 17, color, 2.2)}<span>{title}</span></div><div class="lb">{body}</div></div>'''

def ver(id_, name, n, extra, green=False):
    return f'''<div class="card ver{' cc' if green else ''}" id="{id_}">
  <div class="vrow"><span class="vb">{id_.replace('_','-')}</span><span class="vn">{name}</span></div>
  <div class="vs">{n} {"=" if green else "·"} {extra}</div></div>'''

def exp(icon, id_, name, body):
    return f'''<div class="card exp" id="{id_}"><div class="tile ev">{ic(icon, 20, "#5b3fcf", 2)}</div>
  <div><div class="ttl"><span class="eid">{id_}</span> {name}</div><div class="sub">{body}</div></div></div>'''

def head(n, t, c):
    return f'<div class="hd"><span class="num" style="background:{c}">{n}</span>{t}</div>'

body = f'''
<div class="grid">
 <div class="col" id="c1">{head(1, "Sources", "#334155")}
  {src("radio-tower", "#2563eb", "ToN-IoT", "XSS and SQLi<br>campaign-level labels")}
  {src("scroll-text", "#0f8a68", "Zaker access log", "real benign traffic<br>10.4 M lines")}
  {src("folder-git-2", "#7c3aed", "Repositories + IMDb", "payload lists<br>benign text")}
  {src("eye-off", "#b45309", "OpenAppSec", "692 recordings of<br>542 websites + attacks", '<span class="held">held out</span>')}
  {src("globe", "#0891b2", "Common Crawl", "benign URLs<br>~50,000 domains")}
 </div>
 <div class="col" id="c2">{head(2, "Label checking (CRS)", "#b45309")}
  <div class="crs" id="crs">
   <div class="crstop">{ic("shield-check", 34, "#b45309", 2)}<div><div class="b">OWASP CRS 3.3.9</div><div class="mut">ModSecurity 3.0.14 · PL1 · threshold 5</div></div></div>
   {lane("filter", "#0f8a68", "Filter <i>(benign sources only)</i>", "Zaker −3,185 · ToN benign −21<br>Common Crawl −1,701")}
   {lane("search-check", "#c0262d", "Label audit <i>(ToN-IoT attacks)</i>", "XSS detection 7.9% → 79.6%<br>depending on representation;<br>sqlmap signature ≈ 17 pp")}
   {lane("gauge", "#9a5b00", "Reference only <i>(OpenAppSec)</i>", "FPR 15.1% · detection 87.1%<br>flagged label issue:<br>28,314 traversal records")}
  </div>
 </div>
 <div class="col" id="c3">{head(3, "Pipeline: corpus versions", "#0f8a68")}
  {ver("D0", "raw records", "13.51 M", "E1 overlap 31%")}
  {ver("D0S", "source-specific filtering", "13.35 M", "E1 overlap 25%")}
  {ver("D1", "extraction &amp; normalization", "11.41 M", "E1 overlap 28%")}
  {ver("D2", "exact deduplication", "2.25 M", "E1 overlap 0%")}
  {ver("D2_CC", "D2 + Common Crawl", "2.54 M", "D2 + 295,663 benign", True)}
 </div>
 <div class="col" id="c4">{head(4, "Evaluation", "#5b3fcf")}
  <div class="models">{ic("git-fork", 15, "#2a78d6")} XGBoost {ic("sigma", 15, "#c2410c")} Logistic regression {ic("brain-circuit", 15, "#0f8a68")} 1D CNN</div>
  {exp("shuffle", "E1", "Random split", "D1 → D2: Macro-F1 seemingly drops<br>(test shares text with training)")}
  {exp("split", "E2", "Overlap-free split", "D1 → D2: Macro-F1 rises (10/10 seeds),<br>benign FPR 2.4–5.2× lower")}
  {exp("eye-off", "E3", "OpenAppSec held out (542 websites)", "D2: FPR 37–51%<br>D2-CC: FPR 3.7–7.6%")}
  {exp("sliders-horizontal", "E4/E5", "Dose and adaptation", "10,000 target requests:<br>FPR 0.09–1.04%; E5S: also on<br>unseen websites; more websites = lower FPR")}
  {exp("boxes", "E7", "Unseen attack families", "52 CRS rule-defined groups: unseen<br>rule-defined groups 98.5–99.9% detected;<br>unseen UTF-7 XSS: 6–33%")}
 </div>
</div>
<div class="msg">{ic("lightbulb", 20, "#b91c1c", 2)}<span>The evaluation protocol can <b>reverse</b> conclusions about data preparation (E1 vs E2); the <b>diversity of legitimate traffic</b> determines transfer to a held-out data source (E3–E5S); unseen <b>encodings</b>, not unseen CRS rule-defined groups, break detection (E7).</span></div>
<svg id="wires" xmlns="http://www.w3.org/2000/svg"><defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="#64748b"/></marker></defs></svg>
'''

css = '''
*{box-sizing:border-box;margin:0;padding:0}
body{background:#fff;font-family:Inter,sans-serif;color:#0f172a;-webkit-font-smoothing:antialiased}
#fig{position:relative;width:1300px;padding:22px 24px 20px;background:#fff}
.ic{display:inline-block;vertical-align:middle;flex:none}
.grid{display:grid;grid-template-columns:232px 270px 262px 1fr;column-gap:40px;position:relative;z-index:1}
.col{display:flex;flex-direction:column;gap:11px}
.hd{display:flex;align-items:center;gap:9px;font-weight:700;font-size:17px;height:30px;margin-bottom:4px;white-space:nowrap}
.num{width:25px;height:25px;border-radius:50%;color:#fff;font-size:14px;display:inline-flex;align-items:center;justify-content:center;flex:none}
.card{background:#fff;border:1.4px solid #d8dee8;border-radius:11px;padding:10px 12px}
.src{display:flex;gap:11px;align-items:center;border-left:4px solid var(--c);flex:1}
.tile{width:38px;height:38px;border-radius:9px;background:#f4f6fa;display:flex;align-items:center;justify-content:center;flex:none}
.tile.ev{background:#f1edfd}
.ttl{font-weight:700;font-size:15px;display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.sub{font-size:13.5px;color:#475569;line-height:1.35;margin-top:2px}
.held{font-size:11.5px;font-weight:700;color:#fff;background:#b45309;border-radius:20px;padding:1px 8px}
.crs{border:1.4px solid #f0cf9f;background:#fffaf2;border-radius:12px;padding:13px;display:flex;flex-direction:column;gap:11px;flex:1}
.crstop{display:flex;gap:11px;align-items:center;padding-bottom:9px;border-bottom:1px dashed #efcf9e}
.b{font-weight:700;font-size:16px}.mut{font-size:12.5px;color:#64748b}
.lane{background:#fff;border:1.2px solid #eadcc6;border-left:4px solid var(--c);border-radius:8px;padding:8px 10px;flex:1}
.lh{display:flex;gap:6px;align-items:center;font-weight:700;font-size:14px;color:var(--c)}
.lh i{font-weight:500;color:#64748b;font-style:italic}
.lb{font-size:13.2px;color:#334155;margin-top:4px;line-height:1.38}
.ver{border-color:#b9dccb;background:#f6fbf8;flex:1;display:flex;flex-direction:column;justify-content:center}
.ver.cc{border-color:#0f8a68;background:#e4f4ec;border-width:1.8px}
.vrow{display:flex;align-items:center;gap:8px}
.vb{background:#0f8a68;color:#fff;font-weight:800;font-size:13px;border-radius:6px;padding:2px 7px;min-width:46px;text-align:center}
.ver.cc .vb{background:#0b6b51}
.vn{font-weight:700;font-size:14.5px}
.vs{font-size:13px;color:#475569;margin-top:5px;font-variant-numeric:tabular-nums}
.models{display:flex;align-items:center;gap:5px;font-size:12.8px;color:#475569;font-weight:600;margin:-6px 0 -2px;white-space:nowrap}
.exp{display:flex;gap:11px;align-items:center;border-color:#d9d0f6;border-left:4px solid #5b3fcf;flex:1}
.eid{color:#5b3fcf;font-weight:800}
.msg{position:relative;z-index:1;margin-top:18px;display:flex;gap:10px;align-items:center;border:1.4px solid #fecaca;background:#fff5f5;border-radius:11px;padding:11px 15px;font-size:15px;color:#7f1d1d;line-height:1.4}
#wires{position:absolute;left:0;top:0;width:100%;height:100%;z-index:0;pointer-events:none;overflow:visible}
'''

js = '''
const F=document.getElementById('fig').getBoundingClientRect();
const W=document.getElementById('wires');
const r=e=>{const b=e.getBoundingClientRect();return {l:b.left-F.left,r:b.right-F.left,t:b.top-F.top,b:b.bottom-F.top,cy:(b.top+b.bottom)/2-F.top,cx:(b.left+b.right)/2-F.left}};
function path(d,dash){const p=document.createElementNS('http://www.w3.org/2000/svg','path');p.setAttribute('d',d);p.setAttribute('fill','none');
 p.setAttribute('stroke','#64748b');p.setAttribute('stroke-width','1.6');p.setAttribute('marker-end','url(#ah)');if(dash)p.setAttribute('stroke-dasharray','4 3');W.appendChild(p);}
function line(d){const p=document.createElementNS('http://www.w3.org/2000/svg','path');p.setAttribute('d',d);p.setAttribute('fill','none');p.setAttribute('stroke','#64748b');p.setAttribute('stroke-width','1.6');W.appendChild(p);}
const crs=r(document.getElementById('crs'));
// sources -> CRS
document.querySelectorAll('.src').forEach(s=>{const a=r(s);path(`M${a.r+3},${a.cy} L${crs.l-3},${a.cy}`);});
// CRS -> D0 and D2-CC
const d0=r(document.getElementById('D0')), dcc=r(document.getElementById('D2_CC'));
path(`M${crs.r+3},${d0.cy} L${d0.l-3},${d0.cy}`);
path(`M${crs.r+3},${dcc.cy} L${dcc.l-3},${dcc.cy}`);
// version chain
const ids=['D0','D0S','D1','D2'];
for(let i=0;i<ids.length-1;i++){const a=r(document.getElementById(ids[i])),b=r(document.getElementById(ids[i+1]));path(`M${a.cx},${a.b+1} L${b.cx},${b.t-2}`);}
const d2=r(document.getElementById('D2'));path(`M${d2.cx},${d2.b+1} L${dcc.cx},${dcc.t-2}`);
// bracket from pipeline to experiments
const xb=d0.r+20; line(`M${d0.r},${d0.cy} L${xb},${d0.cy} L${xb},${dcc.cy} L${dcc.r},${dcc.cy}`);
document.querySelectorAll('.exp').forEach(e=>{const a=r(e);path(`M${xb},${a.cy} L${a.l-3},${a.cy}`);});
'''

html = f'<!doctype html><html><head><meta charset="utf-8"><style>{css}</style></head><body><div id="fig">{body}</div><script>{js}</script></body></html>'
(OUT / "overview.html").write_text(html, encoding="utf8")

async def main():
    from playwright.async_api import async_playwright
    async with async_playwright() as p:
        b = await p.chromium.launch()
        pg = await b.new_page(device_scale_factor=3, viewport={"width": 1360, "height": 900})
        await pg.goto(f"file://{OUT/'overview.html'}"); await pg.wait_for_timeout(400)
        el = await pg.query_selector("#fig"); bb = await el.bounding_box()
        await el.screenshot(path=str(OUT / "fig1_overview.png"))
        await pg.pdf(path=str(OUT / "fig1_overview.pdf"), width=f"{bb['width']}px", height=f"{bb['height']+2}px",
                     print_background=True, margin={"top": "0", "bottom": "0", "left": "0", "right": "0"}, page_ranges="1")
        await b.close()
asyncio.run(main())
print("ok")
