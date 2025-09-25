#!/usr/bin/env python3
import argparse, json, os, hashlib, zipfile, re
from utils_t2 import (
    read_zip_texts, representative_date_utc7, is_honsen, unicode_escape_density,
    max_whitespace_run, find_keywords, normalize_ts_utc7_light, cooccurrence_triald_area,
    detect_clipboard_fingerprint, ngram_overlap, ensure_dir, sha256_file
)
from outputs import (
    write_csv, write_json, write_txt, write_pdf_report, write_zip_result,
    write_5w2y_csv, write_5w2y_json, write_5w2y_txt, write_5w2y_pdf
)

def score_t2(text, cfg):
    w = cfg["score_weights"]; s=0; reasons=[]
    jp_hits = find_keywords(text)["jp_tamper_hits"]
    if jp_hits>0: s+=w["jp_tamper"]; reasons.append(f"JP_TAMPER_hits={jp_hits}")
    dens = unicode_escape_density(text)
    if dens>=cfg["unicode_threshold_per_10k"]: s+=w["unicode_density"]; reasons.append(f"unicode_density={dens}/10k")
    wsrun = max_whitespace_run(text)
    if wsrun>=cfg["whitespace_run_threshold"]: s+=w["whitespace_run"]; reasons.append(f"whitespace_run={wsrun}")
    if not normalize_ts_utc7_light(text): s+=w["time_nonmonotonic_t2"]; reasons.append("time_nonmonotonic_t2")
    if cooccurrence_triald_area(text): s+=w["triald_abtest_near"]; reasons.append("triald/ABTest_near")
    if re.search(r"\b(PID|SessionID)\b", text) is None:
        s+=w["pid_session_missing"]; reasons.append("pid/session_missing")
    if detect_clipboard_fingerprint(text): s+=w["clipboard_or_wrap"]; reasons.append("clipboard_or_wrap")
    return s, reasons

def label_from_score(score):
    return "FOUND" if score>=10 else ("REVIEW" if 5<=score<=9 else "NO_TAMPER")

def build_5w2y(zipname, inner, rep, role, label, score, reasons):
    return {
        "WHEN": rep,
        "WHERE": f"{zipname} :: {inner}",
        "WHO": "unknown",
        "WHAT": f"chat fragment result = {label} (score={score}, role={role})",
        "HOW": "; ".join(reasons) or "-",
        "WHY": "unknown",
        "YES_NO": "YES" if label=="FOUND" else ("MAYBE" if label=="REVIEW" else "NO"),
        "SUPPORTING": reasons
    }

def run_t2(path, out_dir, cfg):
    per_file_dir = os.path.join(out_dir, "per_file"); ensure_dir(per_file_dir)
    h_dir = os.path.join(per_file_dir, "honsen"); s_dir = os.path.join(per_file_dir, "sub")
    ensure_dir(h_dir); ensure_dir(s_dir)
    summaries_dir = os.path.join(out_dir, "summaries"); ensure_dir(summaries_dir)

    manifest=[]; chain_lines=[]

    zips = [path] if (os.path.isfile(path) and path.lower().endswith(".zip")) else            [os.path.join(path, fn) for fn in os.listdir(path) if fn.lower().endswith(".zip")]

    for z in zips:
        zsha = sha256_file(z); chain_lines.append(f"{os.path.basename(z)},{os.path.getsize(z)},{zsha}")
        for info, text in read_zip_texts(z):
            rep = representative_date_utc7(text)
            role = "honsen" if is_honsen(rep, cfg) else "sub"
            score, reasons = score_t2(text, cfg)
            label = label_from_score(score)

            if 5<=score<=9 and cfg.get("t2_enable_70step_on_review", True):
                seam = ngram_overlap(text, window=12)
                if seam>0:
                    score += 1; reasons.append(f"70step_subscan_ngram_seams={seam}")
                    label = label_from_score(score)

            base_name = os.path.basename(info.filename).replace("/", "_")
            prefix = ("HONSEN-" + rep + "_") if role=="honsen" else ("Sub-" + rep + "_")
            parent = h_dir if role=="honsen" else s_dir
            ofolder = os.path.join(parent, prefix + base_name); ensure_dir(ofolder)

            rows = [{"file":info.filename, "reason":r} for r in reasons] or [{"file":info.filename, "reason":"-"}]
            csv_p = os.path.join(ofolder, prefix + base_name + ".csv")
            json_p= os.path.join(ofolder, prefix + base_name + ".json")
            txt_p = os.path.join(ofolder, prefix + base_name + ".txt")
            pdf_p = os.path.join(ofolder, prefix + base_name + "_REPORT.pdf")

            write_csv(csv_p, rows, ["file","reason"])
            write_json(json_p, {
                "zip_name": os.path.basename(z), "file": info.filename,
                "score": score, "label": label, "reasons": reasons,
                "role": role, "representative_date": rep
            })
            write_txt(txt_p, f"{info.filename}\nlabel={label}\nrole={role}\nrep_date={rep}\nscore={score}\nreasons={', '.join(reasons)}\n")
            note = "This is auxiliary (Sub) file not in the main analysis date." if role=="sub" else None
            write_pdf_report(pdf_p, title=f"T2 Report: {info.filename}", summary=f"{label} / score={score}", bullets=reasons, note=note)

            w2 = build_5w2y(os.path.basename(z), info.filename, rep, role, label, score, reasons)
            w2_csv = os.path.join(ofolder, "5W2Y.csv")
            w2_json= os.path.join(ofolder, "5W2Y.json")
            w2_txt = os.path.join(ofolder, "5W2Y.txt")
            w2_pdf = os.path.join(ofolder, "5W2Y.pdf")
            write_5w2y_csv(w2_csv, w2); write_5w2y_json(w2_json, w2)
            write_5w2y_txt(w2_txt, w2); write_5w2y_pdf(w2_pdf, w2, title=f"5W2Y: {info.filename}")

            manifest.append({
                "zip_name": os.path.basename(z),
                "original_path_in_zip": info.filename,
                "representative_date": rep, "role": role,
                "sha256": hashlib.sha256(text.encode('utf-8',errors='ignore')).hexdigest(),
                "status": label, "score": score, "short_reason": "; ".join(reasons) or "-",
                "output_paths": [csv_p,json_p,txt_p,pdf_p,w2_csv,w2_json,w2_txt,w2_pdf]
            })

    for lang in cfg.get("languages_for_summaries", []):
        pdfp = os.path.join(summaries_dir, f"summary_{lang}.pdf")
        write_pdf_report(pdfp, title=f"Summary ({lang})", summary="Plain-Language Timeline Summary", bullets=[])

    write_zip_result(out_dir, manifest, chain_lines, summaries_dir=summaries_dir)

if __name__=="__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--path", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--config", default="config.json")
    args = ap.parse_args()
    with open(args.config, "r", encoding="utf-8") as f: cfg = json.load(f)
    ensure_dir(args.out)
    run_t2(args.path, args.out, cfg)
