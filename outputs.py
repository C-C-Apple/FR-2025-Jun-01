import os, json, csv, zipfile
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

def _makedirs(p): os.makedirs(os.path.dirname(p), exist_ok=True)
def write_csv(path, rows, headers):
    _makedirs(path)
    with open(path,"w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=headers); w.writeheader()
        for r in rows: w.writerow(r)
def write_json(path,obj):
    _makedirs(path)
    with open(path,"w",encoding="utf-8") as f: json.dump(obj,f,ensure_ascii=False,indent=2)
def write_txt(path,text):
    _makedirs(path)
    with open(path,"w",encoding="utf-8") as f: f.write(text)
def write_pdf_report(path,title,summary,bullets,note=None):
    _makedirs(path)
    c=canvas.Canvas(path,pagesize=A4); w,h=A4; y=h-50
    c.setFont("Helvetica-Bold",14); c.drawString(40,y,title); y-=30
    if note: c.setFont("Helvetica",9); c.drawString(40,y,note); y-=20
    c.setFont("Helvetica",11); c.drawString(40,y,summary); y-=20
    c.setFont("Helvetica",10)
    for b in bullets[:40]:
        c.drawString(50,y,f"• {b}"); y-=14
        if y<60: c.showPage(); y=h-50; c.setFont("Helvetica",10)
    c.showPage(); c.save()
