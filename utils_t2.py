import os, re, zipfile, hashlib
from datetime import datetime
from dateutil import tz
UTC7 = tz.gettz("Asia/Ho_Chi_Minh")
DATE_TOKEN = re.compile(r"\b(20\d{2}-\d{2}-\d{2})\b")
EPOCH = re.compile(r"\b(1[6-9]\d{8,10}|[2-9]\d{9,12})\b")
JP_TAMPER_TERMS = re.compile(r"(認証|設定|追跡|許可|監視|共有|可能性|確認|秘密|アクセス|位置情報|指令|認可|同期|検証|証跡|通信|遮断|復元|退避|削除)")
UNICODE_ESC = re.compile(r"(\\u[0-9a-fA-F]{4}|\\U[0-9a-fA-F]{8})")

def ensure_dir(p): os.makedirs(p, exist_ok=True)
def sha256_file(path):
    h=hashlib.sha256()
    with open(path,"rb") as f:
        for chunk in iter(lambda: f.read(1<<20), b""): h.update(chunk)
    return h.hexdigest()
def read_zip_texts(zip_path):
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            if info.is_dir(): continue
            with zf.open(info) as fp:
                raw = fp.read()
                try: text = raw.decode("utf-8", errors="ignore")
                except: text = raw.decode("latin-1", errors="ignore")
            yield info, text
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
def is_honsen(date_str, cfg):
    return date_str in set(cfg.get("target_dates", []))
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
def normalize_ts_utc7_light(text):
    times = re.findall(r"\b(\d{2}:\d{2}:\d{2})\b", text)
    prev=None
    for t in times:
        if prev and t < prev: return False
        prev=t
    return True
def cooccurrence_triald_area(text):
    return bool(re.search(r"\b(triald|TRILogEvent|AB[Tt]est|variant|bucket)\b", text))
def detect_clipboard_fingerprint(text):
    if re.search(r"^\s{2,}\S", text, flags=re.M): return True
    if text.count("\n\n")>=10: return True
    lines = text.splitlines()
    widths = [len(l) for l in lines if l]
    if not widths: return False
    import statistics
    m = statistics.median(widths)
    return 80<=m<=120
def ngram_overlap(text, window=12):
    words = re.findall(r"\w+", text.lower())
    if len(words)<window*4: return 0
    from collections import Counter
    grams = [" ".join(words[i:i+window]) for i in range(len(words)-window)]
    c = Counter(grams)
    return sum(1 for k,v in c.items() if v>=3)
