"""Build a portable offline walkthrough from a successful synthetic browser run."""

import base64
import html
import json

STEPS = [
    (
        "intake",
        "Three complaints, one batch",
        "An analyst maps a synthetic CSV. All three records reached review. "
        "SYN-002 was unavailable, with no evidence or score. "
        "All three early draft requests returned HTTP 409.",
    ),
    (
        "graph",
        "Two captures share a payment address",
        "In the Tamil graph, find the expanded payment relation. "
        "Both references matched the stored edge and signed captures for SYN-001 and SYN-003. "
        "The shared address is an investigative lead.",
    ),
    (
        "review",
        "A supervisor reviews the evidence",
        "SYN-001 shows 24 Section C labels. After verification, the analyst downloaded "
        "English DOCX and PDF drafts. Their file headers and hashes matched. Nothing was sent.",
    ),
    (
        "monitor",
        "A payment change reopens review",
        "The fixture changed the address and advanced the scheduled check. "
        "One alert survived reload. TRACE verified the new capture, retired the stale link "
        "and required reassessment.",
    ),
]


def publish(screens, evidence, docs):
    if evidence["status"] != "passed" or len(screens) != len(STEPS):
        raise ValueError("Incomplete demonstration")
    slides = []
    for key, title, caption in STEPS:
        image = screens[key]
        if not image.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError("Invalid browser screen")
        data = base64.b64encode(image).decode("ascii")
        slides.append(
            f"<section><article><h1>{title}</h1><p>{caption}</p></article>"
            f'<figure><img alt="{title}" src="data:image/png;base64,{data}"></figure></section>'
        )
    record = html.escape(json.dumps(evidence, indent=2, sort_keys=True))
    slides.append(
        "<section><article><h1>Check the run</h1><p>Local synthetic validation. "
        "The hashes identify the tested artifacts. This summary is unsigned.</p></article>"
        f"<pre>{record}</pre></section>"
    )
    page = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>TRACE | Synthetic case walkthrough</title>
<style>
*{box-sizing:border-box}body{background:#0b2031;color:#f4fafc;margin:0 auto;width:92%;
font:18px/1.5 system-ui}header,nav{display:flex;align-items:center;gap:1em}
header{height:12vh;justify-content:space-between;color:#73e0c6;letter-spacing:.08em}
section{display:grid;grid-template-columns:30% 1fr;gap:4%;height:84vh;align-items:center}
section[hidden]{display:none}h1{font-size:clamp(30px,3.5vw,64px);line-height:1.08}
p{color:#c4d9e6;font-size:clamp(18px,1.5vw,28px)}
figure,pre{margin:0;max-height:82vh;overflow:auto;min-width:0;background:white;
color:#102c40;border-radius:10px}pre{padding:2em;font-size:15px;white-space:pre-wrap;overflow-wrap:anywhere}
img{width:100%;display:block;cursor:zoom-in}img.zoom{width:155%;cursor:zoom-out}
button{background:#73e0c6;color:#092235;font:inherit;padding:.35em .8em;border:0;
border-radius:6px;cursor:pointer}button:disabled{opacity:.4}
@media(max-width:800px){section{display:block}header{height:auto;flex-wrap:wrap}body{padding:1em 0}}
</style><header><strong>TRACE &nbsp; / &nbsp; SYNTHETIC REPLAY</strong>
<nav><button id="back">Back</button><span id="count" aria-live="polite"></span>
<button id="next">Next</button></nav></header>"""
    page += (
        "".join(slides)
        + """<script>
const slides=document.querySelectorAll('section'), get=id=>document.getElementById(id)
let i=0
function show(n){
 i=Math.max(0,Math.min(slides.length-1,n))
 slides.forEach((s,k)=>s.hidden=k!==i)
 get('count').textContent=(i+1)+' / '+slides.length
 get('back').disabled=i===0
 get('next').disabled=i===slides.length-1
}
get('back').onclick=()=>show(i-1)
get('next').onclick=()=>show(i+1)
document.onkeydown=e=>{if(e.key==='ArrowRight')show(i+1);if(e.key==='ArrowLeft')show(i-1)}
document.querySelectorAll('img').forEach(img=>img.onclick=()=>img.classList.toggle('zoom'))
show(0)
</script></html>"""
    )
    target = docs / "TRACE_DEMO.html"
    target.write_text(page, encoding="utf-8")
