
from __future__ import annotations
import csv, io, ipaddress, json, os, platform, re, shutil, socket, sqlite3, subprocess, threading, time
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from flask import Flask, Response, jsonify, redirect, render_template, request, url_for

BASE = Path(__file__).resolve().parent
DB_PATH = BASE / "data" / "sentinel.db"
app = Flask(__name__)
scan_lock = threading.Lock()
scan_state = {"running": False, "message": "جاهز", "progress": 0, "last_scan_id": None}

CAMERA_PORTS = {554, 8554, 8000, 8001, 8080, 8899, 34567, 37777, 9000, 10554}
RISKY_PORTS = {21, 23, 2323, 3389, 5900}
COMMON_PORTS = sorted({
    21,22,23,53,80,81,443,445,554,631,1900,5000,5353,7001,8000,8001,
    8080,8081,8443,8554,8899,9000,10554,34567,37777,3389,5900
})
CAMERA_WORDS = {
    "camera","ipcam","webcam","nvr","dvr","onvif","rtsp","hikvision","dahua",
    "ezviz","imou","reolink","tapo","axis","uniview","vstarcam","xmeye","wyze","arlo","ring"
}
DEVICE_RULES = {
    "كاميرا أو مسجل": CAMERA_WORDS,
    "راوتر/شبكة": {"router","gateway","openwrt","mikrotik","ubiquiti","tp-link","netgear"},
    "طابعة": {"printer","ipp","laserjet","epson","canon","brother"},
    "تلفاز/وسائط": {"tv","chromecast","roku","appletv","airplay","dlna"},
    "هاتف/جهاز شخصي": {"iphone","ipad","android","galaxy","pixel","mobile"},
}

def utcnow():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    DB_PATH.parent.mkdir(exist_ok=True)
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS scans(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          started_at TEXT NOT NULL, finished_at TEXT, network TEXT NOT NULL,
          engine TEXT, device_count INTEGER DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS devices(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          scan_id INTEGER NOT NULL, ip TEXT, mac TEXT, hostname TEXT, vendor TEXT,
          services_json TEXT, open_ports_json TEXT, device_type TEXT,
          rule_score REAL, anomaly_score REAL, final_score REAL,
          severity TEXT, confidence REAL, reasons_json TEXT, recommendations_json TEXT,
          first_seen TEXT, last_seen TEXT, is_new INTEGER DEFAULT 0,
          FOREIGN KEY(scan_id) REFERENCES scans(id)
        );
        CREATE TABLE IF NOT EXISTS trusted(
          mac TEXT PRIMARY KEY, label TEXT, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS device_history(
          mac TEXT PRIMARY KEY, first_seen TEXT, last_seen TEXT,
          seen_count INTEGER DEFAULT 0, last_ports_json TEXT, last_ip TEXT
        );
        """)
init_db()

def command(args, timeout=120):
    kw = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
              errors="ignore", timeout=timeout)
    if platform.system().lower() == "windows":
        kw["creationflags"] = subprocess.CREATE_NO_WINDOW
    try:
        p = subprocess.run(args, **kw)
        return p.returncode, p.stdout, p.stderr
    except Exception as e:
        return 1, "", str(e)

def local_network():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    except Exception:
        ip = socket.gethostbyname(socket.gethostname())
    finally:
        s.close()
    return str(ipaddress.ip_network(f"{ip}/24", strict=False))

def nmap_available():
    return shutil.which("nmap") is not None

def parse_nmap_xml(xml_text):
    import xml.etree.ElementTree as ET
    devices = []
    root = ET.fromstring(xml_text)
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.attrib.get("state") != "up":
            continue
        ip = mac = vendor = ""
        for addr in host.findall("address"):
            if addr.attrib.get("addrtype") == "ipv4": ip = addr.attrib.get("addr","")
            if addr.attrib.get("addrtype") == "mac":
                mac = addr.attrib.get("addr","").upper()
                vendor = addr.attrib.get("vendor","")
        hostname = ""
        h = host.find("hostnames/hostname")
        if h is not None: hostname = h.attrib.get("name","")
        ports, services = [], []
        for p in host.findall("ports/port"):
            st = p.find("state")
            if st is None or st.attrib.get("state") != "open": continue
            port = int(p.attrib.get("portid",0)); ports.append(port)
            svc = p.find("service")
            d = {"port": port, "protocol": p.attrib.get("protocol","tcp")}
            if svc is not None:
                for key in ("name","product","version","extrainfo","tunnel"):
                    if svc.attrib.get(key): d[key] = svc.attrib[key]
            services.append(d)
        devices.append({"ip":ip,"mac":mac or f"IP:{ip}","vendor":vendor,
                        "hostname":hostname,"ports":ports,"services":services})
    return devices

def nmap_scan(network):
    # مسح معتدل وآمن للشبكة المملوكة: اكتشاف ثم TCP connect/version-light.
    rc, out, err = command(["nmap","-sn","-oX","-",network], 180)
    if rc != 0: raise RuntimeError(err or "فشل اكتشاف الأجهزة")
    live = [d["ip"] for d in parse_nmap_xml(out) if d.get("ip")]
    if not live: return [], "Nmap"
    targets = live[:254]
    ports = ",".join(map(str, COMMON_PORTS))
    rc, out, err = command(["nmap","-sT","-sV","--version-light","-T3",
                            "--max-retries","1","--host-timeout","35s",
                            "-p",ports,"-oX","-"] + targets, 420)
    if rc != 0 and not out: raise RuntimeError(err or "فشل فحص الخدمات")
    return parse_nmap_xml(out), "Nmap + Service Detection"

def ping(ip):
    args = ["ping","-n","1","-w","300",ip] if platform.system().lower()=="windows" else ["ping","-c","1","-W","1",ip]
    rc, out, _ = command(args, 2)
    return rc == 0

def fallback_scan(network):
    net = ipaddress.ip_network(network, strict=False)
    hosts = [str(x) for x in net.hosts()]
    alive = []
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=64) as ex:
        for ip, ok in zip(hosts, ex.map(ping, hosts)):
            if ok: alive.append(ip)
    devices=[]
    for ip in alive:
        ports=[]
        for p in COMMON_PORTS:
            s=socket.socket(); s.settimeout(.18)
            try:
                if s.connect_ex((ip,p))==0: ports.append(p)
            finally: s.close()
        try: host=socket.gethostbyaddr(ip)[0]
        except Exception: host=""
        devices.append({"ip":ip,"mac":f"IP:{ip}","vendor":"","hostname":host,
                        "ports":ports,"services":[{"port":p,"name":""} for p in ports]})
    return devices, "Python Fallback"

def text_blob(d):
    return " ".join([
        d.get("hostname",""), d.get("vendor",""),
        json.dumps(d.get("services",[]), ensure_ascii=False)
    ]).lower()

def classify(d):
    blob=text_blob(d); ports=set(d["ports"])
    if ports & {554,8554,34567,37777}: return "كاميرا أو مسجل"
    for typ, words in DEVICE_RULES.items():
        if any(w in blob for w in words): return typ
    if 631 in ports: return "طابعة"
    if 1900 in ports or 5353 in ports: return "جهاز ذكي/وسائط"
    return "غير معروف"

def rule_analysis(d, previous_ports, trusted):
    ports=set(d["ports"]); blob=text_blob(d); score=0; reasons=[]; rec=[]
    cam=sorted(ports & CAMERA_PORTS)
    if cam:
        score += min(46, 18 + 7*len(cam))
        reasons.append(f"منافذ مرتبطة بكاميرات/مسجلات: {cam}")
    words=sorted(w for w in CAMERA_WORDS if w in blob)
    if words:
        score += min(32, 12 + 4*len(words))
        reasons.append("بصمات خدمة/اسم: "+", ".join(words[:8]))
    risky=sorted(ports & RISKY_PORTS)
    if risky:
        score += 9 + 3*len(risky)
        reasons.append(f"خدمات قديمة أو حساسة مكشوفة: {risky}")
        rec.append("تعطيل Telnet/FTP/VNC/RDP غير الضرورية أو تقييدها.")
    new_ports=sorted(ports-set(previous_ports))
    if previous_ports and new_ports:
        score += min(18, 4*len(new_ports))
        reasons.append(f"منافذ جديدة منذ الظهور السابق: {new_ports}")
    if not trusted:
        score += 8
        reasons.append("الجهاز غير موجود في قائمة الأجهزة الموثوقة.")
    if 554 in ports and ports & {80,81,443,8080,8443}:
        score += 18
        reasons.append("اجتماع RTSP مع واجهة ويب؛ نمط شائع لكاميرات IP.")
    if cam: rec.append("تحقق من موقع الجهاز وغيّر كلمة مروره الافتراضية وحدّث برمجته.")
    if score >= 55: rec.append("اعزل الجهاز مؤقتاً في شبكة الضيوف أو احظره من الراوتر حتى التحقق.")
    return min(score,100), reasons, rec

def feature_vector(d, is_new, changed_ports):
    ports=set(d["ports"])
    return [
        len(ports), len(ports & CAMERA_PORTS), len(ports & RISKY_PORTS),
        int(554 in ports), int(80 in ports or 443 in ports or 8080 in ports),
        int(is_new), len(changed_ports), len(d.get("services",[]))
    ]

def anomaly_scores(vectors):
    if len(vectors) < 6: return [0.0]*len(vectors)
    try:
        from sklearn.ensemble import IsolationForest
        model=IsolationForest(n_estimators=160, contamination="auto",
                              random_state=42, n_jobs=-1)
        model.fit(vectors)
        raw=-model.score_samples(vectors)
        lo,hi=min(raw),max(raw)
        return [0.0 if hi==lo else round((x-lo)/(hi-lo)*100,1) for x in raw]
    except Exception:
        return [0.0]*len(vectors)

def severity(score):
    if score>=80:return "حرج"
    if score>=55:return "مرتفع"
    if score>=30:return "متوسط"
    return "منخفض"

def execute_scan(network):
    global scan_state
    with scan_lock:
        scan_state.update(running=True,message="بدء الفحص",progress=3)
        started=utcnow()
        with db() as c:
            cur=c.execute("INSERT INTO scans(started_at,network) VALUES(?,?)",(started,network))
            scan_id=cur.lastrowid
        try:
            if nmap_available(): raw,engine=nmap_scan(network)
            else: raw,engine=fallback_scan(network)
            scan_state.update(message="تحليل السلوك وبناء درجة المخاطر",progress=70)
            prepared=[]; vectors=[]
            with db() as c:
                trusted={r["mac"] for r in c.execute("SELECT mac FROM trusted")}
                hist={r["mac"]:r for r in c.execute("SELECT * FROM device_history")}
            for d in raw:
                h=hist.get(d["mac"]); prev=json.loads(h["last_ports_json"]) if h and h["last_ports_json"] else []
                is_new=0 if h else 1
                changed=sorted(set(d["ports"])-set(prev))
                rscore,reasons,recs=rule_analysis(d,prev,d["mac"] in trusted)
                typ=classify(d)
                prepared.append((d,h,is_new,rscore,reasons,recs,typ,changed))
                vectors.append(feature_vector(d,is_new,changed))
            anomalies=anomaly_scores(vectors)
            now=utcnow()
            with db() as c:
                for item,anom in zip(prepared,anomalies):
                    d,h,is_new,rscore,reasons,recs,typ,changed=item
                    # ML لا يطغى على القواعد التفسيرية.
                    final=min(100, round(0.78*rscore + 0.22*anom,1))
                    confidence=min(98, 48 + 7*len(reasons) + (12 if d["services"] else 0))
                    c.execute("""INSERT INTO devices(
                      scan_id,ip,mac,hostname,vendor,services_json,open_ports_json,device_type,
                      rule_score,anomaly_score,final_score,severity,confidence,reasons_json,
                      recommendations_json,first_seen,last_seen,is_new)
                      VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                      (scan_id,d["ip"],d["mac"],d["hostname"],d["vendor"],
                       json.dumps(d["services"],ensure_ascii=False),
                       json.dumps(d["ports"]),typ,rscore,anom,final,severity(final),confidence,
                       json.dumps(reasons or ["لا توجد مؤشرات قوية."],ensure_ascii=False),
                       json.dumps(recs or ["راجع هوية الجهاز من صفحة الراوتر."],ensure_ascii=False),
                       h["first_seen"] if h else now,now,is_new))
                    c.execute("""INSERT INTO device_history(mac,first_seen,last_seen,seen_count,last_ports_json,last_ip)
                      VALUES(?,?,?,?,?,?) ON CONFLICT(mac) DO UPDATE SET
                      last_seen=excluded.last_seen,seen_count=device_history.seen_count+1,
                      last_ports_json=excluded.last_ports_json,last_ip=excluded.last_ip""",
                      (d["mac"],h["first_seen"] if h else now,now,1,json.dumps(d["ports"]),d["ip"]))
                c.execute("UPDATE scans SET finished_at=?,engine=?,device_count=? WHERE id=?",
                          (now,engine,len(raw),scan_id))
            scan_state.update(running=False,message=f"اكتمل: {len(raw)} جهاز",progress=100,last_scan_id=scan_id)
        except Exception as e:
            scan_state.update(running=False,message=f"خطأ: {e}",progress=0,last_scan_id=scan_id)

@app.route("/")
def index():
    with db() as c:
        scan=c.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
        devices=[]
        if scan:
            devices=c.execute("SELECT * FROM devices WHERE scan_id=? ORDER BY final_score DESC",(scan["id"],)).fetchall()
        trusted={r["mac"] for r in c.execute("SELECT mac FROM trusted")}
    parsed=[]
    for x in devices:
        d=dict(x); d["ports"]=json.loads(d["open_ports_json"]); d["reasons"]=json.loads(d["reasons_json"])
        d["trusted"]=d["mac"] in trusted; parsed.append(d)
    return render_template("index.html",scan=scan,devices=parsed,state=scan_state,
                           network=local_network(),nmap=nmap_available())

@app.post("/scan")
def start_scan():
    if scan_state["running"]: return redirect(url_for("index"))
    network=request.form.get("network",local_network()).strip()
    try:
        net=ipaddress.ip_network(network,strict=False)
        if net.version!=4 or net.num_addresses>1024: raise ValueError()
    except Exception:
        return "نطاق غير صالح أو أكبر من /22",400
    threading.Thread(target=execute_scan,args=(str(net),),daemon=True).start()
    return redirect(url_for("index"))

@app.get("/api/status")
def status(): return jsonify(scan_state)

@app.post("/trust/<path:mac>")
def trust(mac):
    label=request.form.get("label","جهاز موثوق")
    with db() as c:
        c.execute("INSERT OR REPLACE INTO trusted(mac,label,created_at) VALUES(?,?,?)",(mac,label,utcnow()))
    return redirect(url_for("index"))

@app.post("/untrust/<path:mac>")
def untrust(mac):
    with db() as c:c.execute("DELETE FROM trusted WHERE mac=?",(mac,))
    return redirect(url_for("index"))

@app.get("/export.csv")
def export_csv():
    sid=request.args.get("scan_id")
    with db() as c:
        if not sid:
            row=c.execute("SELECT id FROM scans ORDER BY id DESC LIMIT 1").fetchone()
            sid=row["id"] if row else 0
        rows=c.execute("SELECT * FROM devices WHERE scan_id=? ORDER BY final_score DESC",(sid,)).fetchall()
    output=io.StringIO(); fields=["ip","mac","hostname","vendor","device_type","open_ports_json","final_score","severity","confidence","reasons_json"]
    w=csv.DictWriter(output,fieldnames=fields); w.writeheader()
    for r in rows:w.writerow({k:r[k] for k in fields})
    return Response("\ufeff"+output.getvalue(),mimetype="text/csv",
                    headers={"Content-Disposition":f"attachment; filename=sentinel_scan_{sid}.csv"})

if __name__=="__main__":
    print("Home Network Sentinel AI Pro: http://127.0.0.1:8765")
    app.run(host="127.0.0.1",port=8765,debug=False,threaded=True)
