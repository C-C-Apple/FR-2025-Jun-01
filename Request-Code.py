# ===== archive: analyzer-t1-v2.3.2.zip =====
# Template-1（生ログ専用）+ 5W2Y 出力を per-file に追加
# 生成物: 各ファイルごとに 5W2Y.{csv,json,txt,pdf} を _REPORT.* と同じフォルダへ出力

# ───────────────────────────────────────────────────────────────────────────────
# File: README.md
# ───────────────────────────────────────────────────────────────────────────────
# Analyzer T1 v2.3.2 (Template-1 only, with 5W2Y)
#
# What this does
#  - Scan raw logs (.ips/.log/.json/.txt) for JP-Tamper terms, unicode-escape density,
#    whitespace anomalies, timestamp non-monotonicity (UTC+7), and triald/ABTest co-occurrence.
#  - For each input file, also generate 5W2Y in CSV/JSON/TXT/PDF.
#
# Quick start
#  1) python3 -m venv .venv && source .venv/bin/activate
#  2) pip install -r requirements.txt
#  3) python main.py --path /path/to/logs --out out_t1 --config config.json
#
# Outputs (packaged as RESULT_<YYYYMMDD>_<input>.zip)
#   per_file/<name>/
#     - <name>.csv/.json/.txt/_REPORT.pdf
#     - 5W2Y.csv / 5W2Y.json / 5W2Y.txt / 5W2Y.pdf   ← NEW
#
# Notes
#  - 5W2Yの WHEN は、ログ内の最頻日（YYYY-MM-DD, UTC+7換算の epoch を含む）を代表日に設定
#  - WHO は不明時は "unknown"。HOW/WHY は検出理由(reasons)から構成

# ───────────────────────────────────────────────────────────────────────────────
# File: requirements.txt
# ───────────────────────────────────────────────────────────────────────────────
reportlab==4.2.2
python-dateutil==2.9.0.post0

# ───────────────────────────────────────────────────────────────────────────────
# File: config.json
# ───────────────────────────────────────────────────────────────────────────────
{
  "unicode_threshold_per_10k": 50,
  "whitespace_run_threshold": 300,
  "score_weights": {
    "jp_tamper": 3,
    "unicode_density": 4,
    "whitespace_run": 3,
    "time_nonmonotonic": 5,
    "triald_abtest_near": 5,
    "pid_session_missing": 5
  }
}

# ───────────────────────────────────────────────────────────────────────────────
# File: main.py
# ───────────────────────────────────────────────────────────────────────────────
#!/usr/bin/env python3
import argparse, json, os, hashlib, re
from utils_t1 import (
    walk_inputs, read_text_safely, unicode_escape_density, max_whitespace_run,
    find_keywords, normalize_ts_utc7, cooccurrence_triald_area, ensure_dir,
    sha256_file, representative_date_utc7
)
from outputs import (
    write_csv, write_json, write_txt, write_pdf_report, write_zip_result,
    write_5w2y_csv, write_5w2y_json, write_5w2y_txt, write_5w2y_pdf
)

def score_t1(text, cfg):
    w = cfg["score_weights"]; s = 0; reasons=[]
    jp_hits = find_keywords(text)["jp_tamper_hits"]
    if jp_hits>0: s+=w["jp_tamper"]; reasons.append(f"JP_TAMPER_hits={jp_hits}")
    dens  = unicode_escape_density(text)
    if dens>=cfg["unicode_threshold_per_10k"]: s+=w["unicode_density"]; reasons.append(f"unicode_density={dens}/10k")
    wsrun = max_whitespace_run(text)
    if wsrun>=cfg["whitespace_run_threshold"]: s+=w["whitespace_run"]; reasons.append(f"whitespace_run={wsrun}")
    if not normalize_ts_utc7(text): s+=w["time_nonmonotonic"]; reasons.append("time_nonmonotonic")
    if cooccurrence_triald_area(text): s+=w["triald_abtest_near"]; reasons.append("triald/ABTest_near")
    if re.search(r"\b(PID|SessionID)\b", text) is None:
        s+=5; reasons.append("pid/session_missing")
    return s, reasons

def label_from_score(score):
    return "FOUND" if score>=10 else ("REVIEW" if 5<=score<=9 else "NO_TAMPER")

def build_5w2y(name, text, label, score, reasons):
    rep = representative_date_utc7(text)
    return {
        "WHEN": rep,
        "WHERE": name,
        "WHO": "unknown",
        "WHAT": f"log scan result = {label} (score={score})",
        "HOW": "; ".join(reasons) or "-",
        "WHY": "unknown",
        "YES_NO": "YES" if label=="FOUND" else ("MAYBE" if label=="REVIEW" else "NO"),
        "SUPPORTING": reasons
    }

def run_t1(path, out_dir, cfg):
    manifest=[]; chain_lines=[]
    per_file_dir = os.path.join(out_dir, "per_file"); ensure_dir(per_file_dir)
    for fpath in walk_inputs(path, allow_zip=False):
        name = os.path.basename(fpath)
        text = read_text_safely(fpath)
        score, reasons = score_t1(text, cfg)
        label = label_from_score(score)
        output_paths=[]
        # 5W2Y 準備
        w2 = build_5w2y(name, text, label, score, reasons)

        if label=="NO_TAMPER":
            ofolder = per_file_dir
            ofile = os.path.join(ofolder, f"{name}.txt")
            write_txt(ofile, "No tamper detected\n"); output_paths.append(ofile)
            # 5W2Y 4形式
            write_5w2y_csv(os.path.join(ofolder, "5W2Y.csv"), w2)
            write_5w2y_json(os.path.join(ofolder, "5W2Y.json"), w2)
            write_5w2y_txt (os.path.join(ofolder, "5W2Y.txt" ), w2)
            write_5w2y_pdf (os.path.join(ofolder, "5W2Y.pdf" ), w2, title=f"5W2Y: {name}")
            output_paths += [os.path.join(ofolder,"5W2Y.csv"),os.path.join(ofolder,"5W2Y.json"),
                             os.path.join(ofolder,"5W2Y.txt"),os.path.join(ofolder,"5W2Y.pdf")]
        else:
            ofolder = os.path.join(per_file_dir, name); ensure_dir(ofolder)
            base = os.path.join(ofolder, name)
            rows = [{"file":name, "reason":r} for r in reasons] or [{"file":name, "reason":"-"}]
            csv_p = base + ".csv"; json_p = base + ".json"; txt_p = base + ".txt"; pdf_p = base + "_REPORT.pdf"
            write_csv(csv_p, rows, ["file","reason"])
            write_json(json_p, {"file":name, "score":score, "reasons":reasons})
            write_txt(txt_p, f"{name}\nlabel={label}\nscore={score}\nreasons={', '.join(reasons)}\n")
            write_pdf_report(pdf_p, title=f"T1 Report: {name}", summary=f"{label} / score={score}", bullets=reasons)
            # 5W2Y 4形式
            write_5w2y_csv(os.path.join(ofolder, "5W2Y.csv"), w2)
            write_5w2y_json(os.path.join(ofolder, "5W2Y.json"), w2)
            write_5w2y_txt (os.path.join(ofolder, "5W2Y.txt" ), w2)
            write_5w2y_pdf (os.path.join(ofolder, "5W2Y.pdf" ), w2, title=f"5W2Y: {name}")
            output_paths += [csv_p,json_p,txt_p,pdf_p,
                             os.path.join(ofolder,"5W2Y.csv"),os.path.join(ofolder,"5W2Y.json"),
                             os.path.join(ofolder,"5W2Y.txt"),os.path.join(ofolder,"5W2Y.pdf")]

        sha = sha256_file(fpath)
        manifest.append({
            "original_path": fpath, "sha256": sha, "status": label, "score": score,
            "short_reason": "; ".join(reasons) or "-", "output_paths": output_paths
        })
        chain_lines.append(f"{name},{os.path.getsize(fpath)},{sha}")
    write_zip_result(out_dir, manifest, chain_lines, summaries_dir=None)

if __name__=="__main__":
    import argparse, json
    ap = argparse.ArgumentParser()
    ap.add_argument("--path", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--config", default="config.json")
    args = ap.parse_args()
    with open(args.config, "r", encoding="utf-8") as f: cfg = json.load(f)
    ensure_dir(args.out)
    run_t1(args.path, args.out, cfg)

# ───────────────────────────────────────────────────────────────────────────────
# File: utils_t1.py
# ───────────────────────────────────────────────────────────────────────────────
import os, re, hashlib
from datetime import datetime
from dateutil import tz

UTC7 = tz.gettz("Asia/Ho_Chi_Minh")

JP_TAMPER_TERMS = re.compile(r"(認証|設定|追跡|許可|監視|共有|可能性|確認|秘密|アクセス|位置情報|指令|認可|同期|検証|証跡|通信|遮断|復元|退避|削除)")
UNICODE_ESC     = re.compile(r"(\\u[0-9a-fA-F]{4}|\\U[0-9a-fA-F]{8})")
DATE_TOKEN      = re.compile(r"\b(20\d{2}-\d{2}-\d{2})\b")
EPOCH           = re.compile(r"\b(1[6-9]\d{8,10}|[2-9]\d{9,12})\b")

def ensure_dir(p): os.makedirs(p, exist_ok=True)

def walk_inputs(path, allow_zip=False):
    if os.path.isdir(path):
        for root,_,files in os.walk(path):
            for fn in files:
                if not allow_zip and fn.lower().endswith(".zip"): continue
                yield os.path.join(root, fn)
    else:
        yield path

def read_text_safely(path):
    with open(path, "rb") as f: raw = f.read()
    try: return raw.decode("utf-8")
    except: return raw.decode("latin-1", errors="ignore")

def unicode_escape_density(text):
    if not text: return 0
    cnt = len(UNICODE_ESC.findall(text))
    return int((cnt / max(len(text),1)) * 10000)

def max_whitespace_run(text):
    runs = re.findall(r"(?:\s{2,})", text)
    return max((len(r) for r in runs), default=0)

def find_keywords(text):
    hits = JP_TAMPER_TERMS.findall(text or "")
    return {"jp_tamper_hits": len(hits)}

def normalize_ts_utc7(text):
    times = re.findall(r"\b(\d{2}:\d{2}:\d{2})\b", text); prev=None
    for t in times:
        if prev and t < prev: return False
        prev=t
    return True

def representative_date_utc7(text, fallback="1970-01-01"):
    dates = set(DATE_TOKEN.findall(text))
    for m in EPOCH.findall(text):
        try:
            sec = int(str(m)[:10])
            d = datetime.fromtimestamp(sec, tz=UTC7).strftime("%Y-%m-%d")
            dates.add(d)
        except: pass
    if not dates: return fallback
    from collections import Counter
    return Counter(sorted(dates)).most_common(1)[0][0]

def cooccurrence_triald_area(text):
    return bool(re.search(r"\b(triald|TRILogEvent|AB[Tt]est|variant|bucket)\b", text))

def sha256_file(path):
    h=hashlib.sha256()
    with open(path,"rb") as f:
        for chunk in iter(lambda: f.read(1<<20), b""): h.update(chunk)
    return h.hexdigest()

# ───────────────────────────────────────────────────────────────────────────────
# File: outputs.py
# ───────────────────────────────────────────────────────────────────────────────
import os, json, csv, zipfile
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

def _makedirs(p): os.makedirs(os.path.dirname(p), exist_ok=True)

def write_csv(path, rows, headers):
    _makedirs(path)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=headers); w.writeheader()
        for r in rows: w.writerow(r)

def write_json(path, obj):
    _makedirs(path)
    with open(path, "w", encoding="utf-8") as f: json.dump(obj, f, ensure_ascii=False, indent=2)

def write_txt(path, text):
    _makedirs(path)
    with open(path, "w", encoding="utf-8") as f: f.write(text)

def write_pdf_report(path, title, summary, bullets, note=None):
    _makedirs(path)
    c = canvas.Canvas(path, pagesize=A4)
    w,h = A4; y=h-50
    c.setFont("Helvetica-Bold", 14); c.drawString(40, y, title); y-=30
    if note: c.setFont("Helvetica", 9); c.drawString(40, y, note); y-=20
    c.setFont("Helvetica", 11); c.drawString(40, y, summary); y-=20
    c.setFont("Helvetica", 10)
    for b in bullets[:40]:
        c.drawString(50, y, f"• {b}"); y-=14
        if y<60: c.showPage(); y=h-50; c.setFont("Helvetica", 10)
    c.showPage(); c.save()

# 5W2Y writers
def write_5w2y_csv(path, w2):
    write_csv(path, [w2], ["WHEN","WHERE","WHO","WHAT","HOW","WHY","YES_NO","SUPPORTING"])

def write_5w2y_json(path, w2):
    write_json(path, w2)

def write_5w2y_txt(path, w2):
    txt = (
        f"WHEN: {w2['WHEN']}\nWHERE: {w2['WHERE']}\nWHO: {w2['WHO']}\n"
        f"WHAT: {w2['WHAT']}\nHOW: {w2['HOW']}\nWHY: {w2['WHY']}\n"
        f"YES/NO: {w2['YES_NO']}\nSUPPORTING: {', '.join(w2['SUPPORTING']) if w2['SUPPORTING'] else '-'}\n"
    )
    write_txt(path, txt)

def write_5w2y_pdf(path, w2, title="5W2Y"):
    bullets = [
        f"WHEN: {w2['WHEN']}", f"WHERE: {w2['WHERE']}", f"WHO: {w2['WHO']}",
        f"WHAT: {w2['WHAT']}", f"HOW: {w2['HOW']}", f"WHY: {w2['WHY']}",
        f"YES/NO: {w2['YES_NO']}",
        f"SUPPORTING: {', '.join(w2['SUPPORTING']) if w2['SUPPORTING'] else '-'}"
    ]
    write_pdf_report(path, title=title, summary="5W2Y Summary", bullets=bullets)

def write_zip_result(out_dir, manifest, chain_lines, summaries_dir=None):
    mani_p = os.path.join(out_dir, "manifest.json"); write_json(mani_p, manifest)
    chain_p = os.path.join(out_dir, "sha256_chain_generated.txt"); write_txt(chain_p, "\n".join(chain_lines)+("\n" if chain_lines else ""))
    zpath = os.path.join(os.path.dirname(out_dir), f"RESULT_{os.path.basename(out_dir)}.zip")
    with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(mani_p, arcname="manifest.json")
        root = os.path.join(out_dir, "per_file")
        if os.path.isdir(root):
            for dp,_,fs in os.walk(root):
                for fn in fs:
                    p = os.path.join(dp, fn); zf.write(p, arcname=os.path.relpath(p, out_dir))
        if summaries_dir and os.path.isdir(summaries_dir):
            for fn in sorted(os.listdir(summaries_dir)):
                p = os.path.join(summaries_dir, fn); zf.write(p, arcname=f"summaries/{fn}")
        zf.write(chain_p, arcname="sha256_chain_generated.txt")

# ───────────────────────────────────────────────────────────────────────────────
# EOF
# ───────────────────────────────────────────────────────────────────────────────
