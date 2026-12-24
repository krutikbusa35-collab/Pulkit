use hosted_kit::serde_json::{json, Value};
use hosted_kit::tiny_http::{Header, Request, Response, Server};
use hosted_kit::{tiny_http, ureq};
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------- services

struct Svc {
    id: &'static str,
    aliases: &'static str,
    param: &'static str,
    desc: &'static str,
}

const SERVICES: &[Svc] = &[
    Svc { id: "gm", aliases: "gm,gmail,email,mail", param: "email", desc: "Email to linked name / mobile / Aadhaar records" },
    Svc { id: "tg", aliases: "tg,telegram", param: "telegram id", desc: "Telegram user id lookup" },
    Svc { id: "adh", aliases: "adh,aadhaar,aadhar,uid", param: "12-digit aadhaar", desc: "Aadhaar to linked mobile and name records" },
    Svc { id: "vehicle", aliases: "vehicle,rc,car", param: "vehicle reg no", desc: "Vehicle registration (RC) details" },
    Svc { id: "num", aliases: "num,phone,mobile,number", param: "10-digit mobile", desc: "Mobile number to name / address records" },
    Svc { id: "ip", aliases: "ip,ipinfo", param: "ipv4 address", desc: "IP geolocation and ISP info" },
    Svc { id: "pin", aliases: "pin,pincode,zip", param: "6-digit pincode", desc: "Pincode to post office list" },
    Svc { id: "ifsc", aliases: "ifsc,bank", param: "ifsc code", desc: "IFSC to bank branch details" },
    Svc { id: "tc", aliases: "tc,truecaller", param: "10-digit mobile", desc: "Number intel (carrier, location, etc.)" },
    Svc { id: "imei", aliases: "imei", param: "15-digit imei", desc: "IMEI to device details" },
    Svc { id: "ff", aliases: "ff,freefire", param: "free fire uid", desc: "Free Fire account info" },
    Svc { id: "family", aliases: "family,ration", param: "12-digit aadhaar", desc: "Aadhaar to family / ration card members" },
    Svc { id: "insta", aliases: "insta,instagram,ig", param: "instagram username", desc: "Instagram profile info" },
    Svc { id: "gst", aliases: "gst", param: "business name", desc: "GST search by business name" },
    Svc { id: "pantogst", aliases: "pantogst,pan-gst", param: "pan number", desc: "PAN to GST registrations" },
    Svc { id: "bgmi", aliases: "bgmi", param: "bgmi uid", desc: "BGMI account lookup" },
    Svc { id: "osint", aliases: "osint", param: "mobile number", desc: "OSINT search on a number" },
    Svc { id: "num2v", aliases: "num2v,number-to-vehicle", param: "mobile number", desc: "Mobile number to linked vehicles" },
    Svc { id: "pak", aliases: "pak,cnic,nadra", param: "pakistan cnic", desc: "Pakistan CNIC lookup" },
    Svc { id: "v2num", aliases: "v2num,vehicle-to-number", param: "vehicle reg no", desc: "Vehicle to linked mobile numbers" },
    Svc { id: "pan", aliases: "pan", param: "pan number", desc: "PAN card details" },
    Svc { id: "fflike", aliases: "fflike,ff-likes", param: "free fire uid", desc: "Free Fire likes and nickname" },
];

fn resolve_service(name: &str) -> Option<&'static str> {
    let n = name.trim().to_ascii_lowercase();
    for s in SERVICES {
        if s.id == n || s.aliases.split(',').any(|a| a == n) {
            return Some(s.id);
        }
    }
    None
}

// ---------------------------------------------------------------- util

fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn rand_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    } else {
        let n = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(1);
        for i in 0..bytes {
            buf[i] = ((n >> (i % 8)) & 0xff) as u8;
        }
    }
    buf.iter().map(|b| format!("{:02x}", b)).collect()
}

fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let c = b as char;
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' || c == '~' {
            out.push(c);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hexval(b[i + 1]), hexval(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        if b[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(b[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn iso_date(ts: i64) -> String {
    if ts <= 0 {
        return "never".into();
    }
    let secs = ts;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!("{:04}-{:02}-{:02} {:02}:{:02} UTC", y, m, d, rem / 3600, (rem % 3600) / 60)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn parse_query(q: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for part in q.split('&') {
        if part.is_empty() {
            continue;
        }
        let mut it = part.splitn(2, '=');
        let k = pct_decode(it.next().unwrap_or(""));
        let v = pct_decode(it.next().unwrap_or(""));
        out.push((k.to_ascii_lowercase(), v));
    }
    out
}

fn qget(qs: &[(String, String)], k: &str) -> Option<String> {
    qs.iter().find(|(a, _)| a == k).map(|(_, b)| b.clone())
}

fn hget(hdrs: &[(String, String)], k: &str) -> Option<String> {
    hdrs.iter().find(|(a, _)| a == k).map(|(_, b)| b.clone())
}

fn err(code: &str, msg: &str) -> Value {
    json!({"ok": false, "error": {"code": code, "message": msg}})
}

fn jstatus(code: u16, code_str: &str, msg: &str) -> (u16, Value) {
    (code, err(code_str, msg))
}

// ---------------------------------------------------------------- store

struct Store {
    path: PathBuf,
    val: Value,
}

impl Store {
    fn load(dir: &PathBuf) -> Store {
        let _ = fs::create_dir_all(dir);
        let path = dir.join("store.json");
        let val = fs::read_to_string(&path)
            .ok()
            .and_then(|s| hosted_kit::serde_json::from_str::<Value>(&s).ok())
            .filter(|v| v.is_object())
            .unwrap_or_else(|| json!({"settings": default_settings(), "keys": [], "orders": []}));
        let mut st = Store { path, val };
        st.ensure();
        st.save();
        st
    }
    fn ensure(&mut self) {
        if !self.val["settings"].is_object() {
            self.val["settings"] = default_settings();
        }
        if !self.val["keys"].is_array() {
            self.val["keys"] = json!([]);
        }
        if !self.val["orders"].is_array() {
            self.val["orders"] = json!([]);
        }
        if !self.val["settings"]["plans"].is_object() {
            self.val["settings"]["plans"] = default_settings()["plans"].clone();
        }
    }
    fn save(&self) {
        let tmp = self.path.with_extension("json.tmp");
        if let Ok(s) = hosted_kit::serde_json::to_string_pretty(&self.val) {
            if fs::write(&tmp, s).is_ok() {
                let _ = fs::rename(&tmp, &self.path);
            }
        }
    }
}

fn default_settings() -> Value {
    json!({
        "brand": "IntelX Hub",
        "upi_id": "",
        "pay_note": "Pay the amount, then submit your transaction / UTR id. Your key is issued after admin approval.",
        "telegram": "",
        "charge_failed": false,
        "rate_limit_per_min": 120,
        "plans": {
            "monthly": {"label": "Monthly", "price": 299, "days": 30, "credits": 0, "desc": "Unlimited lookups for 30 days", "popular": true},
            "lifetime": {"label": "Lifetime", "price": 1999, "days": 0, "credits": 0, "desc": "Unlimited lookups, never expires"},
            "credits": {"label": "Credits 1000", "price": 149, "days": 0, "credits": 1000, "desc": "1000 successful lookups, no expiry"}
        }
    })
}

// ---------------------------------------------------------------- app

struct App {
    store: Mutex<Store>,
    agent: ureq::Agent,
    admin_key: String,
    upstream_base: String,
    upstream_key: String,
    rate: Mutex<HashMap<String, (i64, u32)>>,
    inflight: AtomicUsize,
}

impl App {
    fn new() -> App {
        let data_dir = PathBuf::from(std::env::var("DATA_DIR").unwrap_or_else(|_| "./data".into()));
        let admin_key = std::env::var("ADMIN_KEY").unwrap_or_else(|_| "admin123".into());
        let upstream_base = std::env::var("UPSTREAM_BASE")
            .unwrap_or_else(|_| "https://intelx-fdth.onrender.com".into());
        let upstream_key = std::env::var("UPSTREAM_KEY").unwrap_or_else(|_| "allinfo".into());
        let cfg = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(45)))
            .http_status_as_error(false)
            .build();
        App {
            store: Mutex::new(Store::load(&data_dir)),
            agent: ureq::Agent::new_with_config(cfg),
            admin_key,
            upstream_base,
            upstream_key,
            rate: Mutex::new(HashMap::new()),
            inflight: AtomicUsize::new(0),
        }
    }

    fn settings(&self) -> Value {
        let s = self.store.lock().unwrap();
        s.val["settings"].clone()
    }
}

// ---------------------------------------------------------------- upstream

fn call_upstream(app: &App, svc: &str, q: &str) -> Result<(u16, String), String> {
    let url = format!(
        "{}/v1/{}?key={}&q={}",
        app.upstream_base.trim_end_matches('/'),
        svc,
        pct_encode(&app.upstream_key),
        pct_encode(q.trim())
    );
    match app.agent.get(&url).call() {
        Ok(mut r) => {
            let st = r.status().as_u16();
            let body = r.body_mut().read_to_string().map_err(|e| e.to_string())?;
            Ok((st, body))
        }
        Err(e) => Err(format!("{}", e)),
    }
}

fn as_count(v: &Value) -> i64 {
    if let Some(n) = v.as_i64() {
        return n;
    }
    if let Some(f) = v.as_f64() {
        return f as i64;
    }
    if let Some(a) = v.as_array() {
        return a.len() as i64;
    }
    0
}

fn derive(svc: &str, up: &Value, data: &Value) -> (bool, i64) {
    let s = data;
    match svc {
        "gm" | "num" | "adh" => {
            let c = as_count(&s["count"]);
            let f = s["found"].as_bool().unwrap_or(c > 0);
            (f || c > 0, if c == 0 && f { 1 } else { c })
        }
        "tg" => {
            let st = s["status"].as_str().unwrap_or("").to_ascii_uppercase();
            let f = st == "SUCCESS" || st == "OK" || st == "ACTIVE" || st == "FOUND";
            (f, if f { 1 } else { 0 })
        }
        "vehicle" => {
            let f = s.get("response").map(|r| !r.is_null()).unwrap_or(false);
            (f, if f { 1 } else { 0 })
        }
        "ip" => {
            let f = s["status"].as_str() == Some("success") || s["data"]["status"].as_str() == Some("success");
            (f, if f { 1 } else { 0 })
        }
        "pin" => {
            let c = as_count(&s["total_records_found"]);
            (c > 0, c)
        }
        "ifsc" => {
            let f = s["success"].as_bool() == Some(true) && !s["data"].is_null();
            (f, if f { 1 } else { 0 })
        }
        "tc" => {
            let f = s["success"].as_bool() == Some(true) && !s["data"].is_null();
            (f, if f { 1 } else { 0 })
        }
        "imei" => {
            let f = !s["result"].is_null();
            (f, if f { 1 } else { 0 })
        }
        "ff" => {
            let f = !s["data"].is_null();
            (f, if f { 1 } else { 0 })
        }
        "family" => {
            let f = s["success"].as_bool() == Some(true) && !s["data"].is_null();
            (f, if f { 1 } else { 0 })
        }
        "insta" => {
            let f = s["status"].as_str() == Some("ok");
            (f, if f { 1 } else { 0 })
        }
        "gst" => {
            let mut c = 0i64;
            if let Some(obj) = s["results"].as_object() {
                for v in obj.values() {
                    c += as_count(&v["gstins"]);
                }
            }
            (c > 0, c)
        }
        "pantogst" => {
            let c = as_count(&s["count"]);
            (c > 0, c)
        }
        "osint" => {
            let txt = s.to_string().to_ascii_lowercase();
            let f = !(txt.contains("no results found") || txt.contains("no record found"));
            (f, if f { 1 } else { 0 })
        }
        "pak" => {
            let msg = s["data"]["message"].as_str().unwrap_or("x");
            let f = !msg.is_empty() || s["data"].as_object().map(|o| o.len() > 1).unwrap_or(false);
            (f, if f { 1 } else { 0 })
        }
        "v2num" => {
            let f = s["success"].as_bool() == Some(true) && !s["result"].is_null();
            (f, if f { 1 } else { 0 })
        }
        "fflike" => {
            let f = !s["PlayerNickname"].is_null();
            (f, if f { 1 } else { 0 })
        }
        _ => {
            let f = up["success"].as_bool().unwrap_or(false);
            (f, if f { 1 } else { 0 })
        }
    }
}

struct Look {
    status: u16,
    body: Value,
    found: bool,
}

fn lookup(app: &App, svc: &str, q: &str, want_raw: bool) -> Look {
    let t0 = Instant::now();
    match call_upstream(app, svc, q) {
        Err(e) => Look {
            status: 502,
            body: err("upstream_error", &format!("Upstream request failed: {}", e)),
            found: false,
        },
        Ok((st, raw_body)) => {
            let up: Value = match hosted_kit::serde_json::from_str(&raw_body) {
                Ok(v) => v,
                Err(_) => {
                    return Look {
                        status: 502,
                        body: err("upstream_bad_response", "Upstream returned a non-JSON response"),
                        found: false,
                    }
                }
            };
            if st == 401 || st == 403 {
                return Look {
                    status: 502,
                    body: err("upstream_auth", "Upstream authentication failed (check server config)"),
                    found: false,
                };
            }
            let up_success = up.get("success").and_then(|v| v.as_bool());
            let msg = up.get("error").and_then(|v| v.as_str()).map(|s| s.to_string());
            if up_success == Some(false) || st >= 400 {
                let m = msg.unwrap_or_else(|| "No record found".into());
                return Look {
                    status: 200,
                    body: json!({
                        "ok": true,
                        "service": svc,
                        "query": q,
                        "found": false,
                        "count": 0,
                        "message": m,
                        "took_ms": t0.elapsed().as_millis() as u64
                    }),
                    found: false,
                };
            }
            let data = up.get("data").cloned().unwrap_or(Value::Null);
            let (found, count) = derive(svc, &up, &data);
            let mut out = json!({
                "ok": true,
                "service": svc,
                "query": q,
                "found": found,
                "count": count,
                "took_ms": t0.elapsed().as_millis() as u64,
                "data": data,
            });
            if let Some(rt) = up.get("response_time_sec") {
                out["upstream_time_sec"] = rt.clone();
            }
            if want_raw {
                out["raw"] = up.clone();
            }
            Look { status: 200, body: out, found }
        }
    }
}

// ---------------------------------------------------------------- detect

fn is_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u16>().map(|n| n <= 255).unwrap_or(false))
}

fn is_vehicle(up: &str) -> bool {
    let b = up.as_bytes();
    if b.len() < 8 || b.len() > 11 {
        return false;
    }
    let mut i = 0;
    let mut n = 0;
    while i < b.len() && b[i].is_ascii_alphabetic() && n < 2 {
        i += 1;
        n += 1;
    }
    if n != 2 {
        return false;
    }
    n = 0;
    while i < b.len() && b[i].is_ascii_digit() && n < 2 {
        i += 1;
        n += 1;
    }
    if n == 0 {
        return false;
    }
    n = 0;
    while i < b.len() && b[i].is_ascii_alphabetic() && n < 3 {
        i += 1;
        n += 1;
    }
    if n == 0 {
        return false;
    }
    let rest = &b[i..];
    rest.len() == 4 && rest.iter().all(|c| c.is_ascii_digit())
}

fn detect(q: &str) -> Vec<&'static str> {
    let s = q.trim();
    if s.is_empty() {
        return vec![];
    }
    if s.contains('@') && !s.contains(' ') {
        if let Some(dom) = s.split('@').nth(1) {
            if dom.contains('.') && dom.len() >= 3 {
                return vec!["gm"];
            }
        }
    }
    if is_ipv4(s) {
        return vec!["ip"];
    }
    if s.is_ascii() {
        let up = s.to_ascii_uppercase();
        let b = up.as_bytes();
        if b.len() == 11
            && b[4] == b'0'
            && b[..4].iter().all(|c| c.is_ascii_alphabetic())
            && b[5..].iter().all(|c| c.is_ascii_alphanumeric())
        {
            return vec!["ifsc"];
        }
        if b.len() == 10
            && b[..5].iter().all(|c| c.is_ascii_alphabetic())
            && b[5..9].iter().all(|c| c.is_ascii_digit())
            && b[9].is_ascii_alphabetic()
        {
            return vec!["pan", "pantogst"];
        }
        if is_vehicle(&up) {
            return vec!["vehicle", "v2num"];
        }
    }
    if s.chars().all(|c| c.is_ascii_digit()) {
        return match s.len() {
            6 => vec!["pin"],
            8 => vec!["ff"],
            10 => vec!["num", "tc", "num2v", "osint", "ff", "fflike"],
            12 => vec!["adh", "family"],
            13 => vec!["pak"],
            15 => vec!["imei"],
            _ => vec!["num"],
        };
    }
    if s.len() <= 30 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.') {
        return vec!["insta", "gst"];
    }
    vec!["gst"]
}

// ---------------------------------------------------------------- auth

fn find_key(store: &Value, key: &str) -> Option<Value> {
    store["keys"]
        .as_array()
        .and_then(|a| a.iter().find(|k| k["key"].as_str() == Some(key)).cloned())
}

fn key_status(k: &Value) -> Result<(), (u16, Value)> {
    if !k["active"].as_bool().unwrap_or(true) {
        return Err(jstatus(403, "key_disabled", "This API key has been disabled."));
    }
    let exp = k["expires_at"].as_i64().unwrap_or(0);
    if exp > 0 && now_secs() > exp {
        return Err(jstatus(403, "key_expired", "This API key has expired. Please renew."));
    }
    Ok(())
}

fn is_unlimited(k: &Value) -> bool {
    k["unlimited"].as_bool().unwrap_or(true)
}

fn key_view(k: &Value) -> Value {
    let key = k["key"].as_str().unwrap_or("");
    let masked = if key.len() > 10 {
        format!("{}...{}", &key[..6], &key[key.len() - 4..])
    } else {
        key.to_string()
    };
    json!({
        "key": masked,
        "plan": k["plan"],
        "label": k["label"],
        "active": k["active"],
        "unlimited": is_unlimited(k),
        "credits_left": if is_unlimited(k) { Value::Null } else { k["credits"].clone() },
        "expires_at": k["expires_at"],
        "expires_at_utc": iso_date(k["expires_at"].as_i64().unwrap_or(0)),
        "total_calls": k["total_calls"],
        "credits_used": k["credits_used"],
        "last_used": k["last_used"],
        "last_used_utc": iso_date(k["last_used"].as_i64().unwrap_or(0)),
    })
}

fn rate_ok(app: &App, key: &str) -> bool {
    let limit = {
        let s = app.store.lock().unwrap();
        s.val["settings"]["rate_limit_per_min"].as_i64().unwrap_or(120)
    };
    if limit <= 0 {
        return true;
    }
    let minute = now_secs() / 60;
    let mut map = app.rate.lock().unwrap();
    if map.len() > 5000 {
        map.retain(|_, v| v.0 == minute);
    }
    let e = map.entry(key.to_string()).or_insert((minute, 0));
    if e.0 != minute {
        *e = (minute, 0);
    }
    e.1 += 1;
    (e.1 as i64) <= limit
}

// apply usage + credits after a batch of lookups. returns credits left (or null)
fn charge(app: &App, key: &str, calls: i64, found: i64) -> Value {
    let mut st = app.store.lock().unwrap();
    let charge_failed = st.val["settings"]["charge_failed"].as_bool().unwrap_or(false);
    let mut credits_left = Value::Null;
    if let Some(keys) = st.val["keys"].as_array_mut() {
        if let Some(k) = keys.iter_mut().find(|k| k["key"].as_str() == Some(key)) {
            let tc = k["total_calls"].as_i64().unwrap_or(0) + calls;
            k["total_calls"] = json!(tc);
            k["last_used"] = json!(now_secs());
            if !k["unlimited"].as_bool().unwrap_or(true) {
                let want = if charge_failed { calls } else { found };
                let cur = k["credits"].as_i64().unwrap_or(0);
                let used_now = want.min(cur).max(0);
                k["credits"] = json!(cur - used_now);
                k["credits_used"] = json!(k["credits_used"].as_i64().unwrap_or(0) + used_now);
                credits_left = k["credits"].clone();
            }
        }
    }
    st.save();
    credits_left
}

// ---------------------------------------------------------------- api

fn run_lookup(app: &App, key: &str, svc: &str, q: &str, raw: bool) -> (u16, Value) {
    let l = lookup(app, svc, q, raw);
    if l.status == 200 {
        let cl = charge(app, key, 1, if l.found { 1 } else { 0 });
        let mut b = l.body;
        if !cl.is_null() {
            b["credits_left"] = cl;
        }
        (200, b)
    } else {
        (l.status, l.body)
    }
}

fn run_multi<'a>(app: &'a App, key: &str, q: &str, svcs: &'a [&'static str], raw: bool) -> (u16, Value) {
    let t0 = Instant::now();
    let looks: Vec<(&'static str, Look)> = thread::scope(|sc| {
        let mut handles = Vec::new();
        for (i, svc) in svcs.iter().enumerate() {
            let svc = *svc;
            handles.push((i, sc.spawn(move || lookup(app, svc, q, raw))));
        }
        let mut v: Vec<(&'static str, Look)> = Vec::new();
        for (i, h) in handles {
            match h.join() {
                Ok(l) => v.push((svcs[i], l)),
                Err(_) => v.push((svcs[i], Look { status: 500, body: err("internal", "lookup thread failed"), found: false })),
            }
        }
        v
    });
    let n = looks.len() as i64;
    let mut found_n = 0i64;
    let mut count_sum = 0i64;
    let mut results = Vec::new();
    for (svc, l) in &looks {
        let mut b = l.body.clone();
        if b["ok"].as_bool() == Some(true) && l.found {
            found_n += 1;
            count_sum += b["count"].as_i64().unwrap_or(0);
        }
        if b.get("service").is_none() {
            b["service"] = json!(svc);
        }
        results.push(b);
    }
    let cl = charge(app, key, n, found_n);
    let mut out = json!({
        "ok": true,
        "mode": "auto",
        "query": q,
        "ran": svcs,
        "found": found_n > 0,
        "count": count_sum,
        "took_ms": t0.elapsed().as_millis() as u64,
        "results": results,
    });
    if !cl.is_null() {
        out["credits_left"] = cl;
    }
    (200, out)
}


// ---------------------------------------------------------------- full chain

fn dig_only(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_digit()).collect()
}

fn norm_mobile(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() || t.len() > 20 {
        return None;
    }
    if !t.chars().all(|c| c.is_ascii_digit() || c == ' ' || c == '-' || c == '+' || c == '(' || c == ')') {
        return None;
    }
    let d = dig_only(t);
    let d = if d.len() == 12 && d.starts_with("91") {
        d[2..].to_string()
    } else if d.len() == 13 && d.starts_with("091") {
        d[3..].to_string()
    } else if d.len() == 11 && d.starts_with('0') {
        d[1..].to_string()
    } else {
        d
    };
    if d.len() == 10 {
        let f = d.as_bytes()[0];
        if f >= b'6' && f <= b'9' {
            return Some(d);
        }
    }
    None
}

fn norm_aadhaar(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() || t.len() > 16 {
        return None;
    }
    if !t.chars().all(|c| c.is_ascii_digit() || c == ' ' || c == '-') {
        return None;
    }
    let d = dig_only(t);
    if d.len() == 12 {
        let f = d.as_bytes()[0];
        if f >= b'2' && f <= b'9' {
            return Some(d);
        }
    }
    None
}

fn norm_vehicle(s: &str) -> Option<String> {
    let t: String = s
        .trim()
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '_')
        .collect::<String>()
        .to_ascii_uppercase();
    if t.len() >= 8 && t.len() <= 11 && is_vehicle(&t) {
        Some(t)
    } else {
        None
    }
}

fn norm_email(s: &str) -> Option<String> {
    let t = s.trim();
    if t.len() < 6 || t.len() > 80 || t.contains(' ') {
        return None;
    }
    let mut it = t.split('@');
    let (a, b) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
    if it.next().is_some() || a.is_empty() || b.is_empty() || !b.contains('.') {
        return None;
    }
    Some(t.to_ascii_lowercase())
}

fn norm_gstin(s: &str) -> Option<String> {
    let t = s.trim().to_ascii_uppercase();
    if t.len() != 15 {
        return None;
    }
    let b = t.as_bytes();
    if !(b[0].is_ascii_digit() && b[1].is_ascii_digit()) {
        return None;
    }
    if !b[2..7].iter().all(|c| c.is_ascii_uppercase()) {
        return None;
    }
    if !b[7..11].iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if !b[11].is_ascii_uppercase() || b[12] != b'Z' {
        return None;
    }
    Some(t)
}

fn norm_pan(s: &str) -> Option<String> {
    let t = s.trim().to_ascii_uppercase();
    if t.len() != 10 {
        return None;
    }
    let b = t.as_bytes();
    if b[0..5].iter().all(|c| c.is_ascii_uppercase())
        && b[5..9].iter().all(|c| c.is_ascii_digit())
        && b[9].is_ascii_uppercase()
    {
        Some(t)
    } else {
        None
    }
}

fn add_uniq(v: &mut Vec<String>, s: String, cap: usize) {
    if v.len() >= cap {
        return;
    }
    if !v.iter().any(|x| x == &s) {
        v.push(s);
    }
}

#[derive(Default)]
struct Ents {
    mobiles: Vec<String>,
    aadhaars: Vec<String>,
    vehicles: Vec<String>,
    emails: Vec<String>,
    gstins: Vec<String>,
    pans: Vec<String>,
}

#[derive(Default)]
struct Prof {
    names: Vec<String>,
    fathers: Vec<String>,
    addrs: Vec<String>,
}

fn collect_ents(v: &Value, key: &str, e: &mut Ents) {
    match v {
        Value::Object(m) => {
            for (k, val) in m {
                collect_ents(val, &k.to_ascii_lowercase(), e);
            }
        }
        Value::Array(a) => {
            for it in a {
                collect_ents(it, key, e);
            }
        }
        Value::String(s) => {
            if key.contains("aadhaar") || key.contains("aadhar") || key == "uid" {
                if let Some(x) = norm_aadhaar(s) {
                    add_uniq(&mut e.aadhaars, x, 12);
                }
            }
            if key.contains("mobile") || key.contains("phone") || key == "number" || key == "num" {
                if let Some(x) = norm_mobile(s) {
                    add_uniq(&mut e.mobiles, x, 12);
                }
            }
            if key.contains("regno") || key.contains("vehicle") || key == "rc" {
                if let Some(x) = norm_vehicle(s) {
                    add_uniq(&mut e.vehicles, x, 8);
                }
            }
            if key.contains("email") || key == "mail" {
                if let Some(x) = norm_email(s) {
                    add_uniq(&mut e.emails, x, 5);
                }
            }
            if key.contains("gstin") || key == "gst" {
                if let Some(x) = norm_gstin(s) {
                    add_uniq(&mut e.gstins, x, 6);
                }
            }
            if key == "pan" || key == "pannumber" {
                if let Some(x) = norm_pan(s) {
                    add_uniq(&mut e.pans, x, 4);
                }
            }
        }
        _ => {}
    }
}

fn collect_prof(v: &Value, key: &str, p: &mut Prof) {
    match v {
        Value::Object(m) => {
            for (k, val) in m {
                collect_prof(val, &k.to_ascii_lowercase(), p);
            }
        }
        Value::Array(a) => {
            for it in a {
                collect_prof(it, key, p);
            }
        }
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() || t.len() > 400 {
                return;
            }
            if t.chars().all(|c| c.is_ascii_digit()) {
                return;
            }
            match key {
                "name" | "full_name" | "fullname" | "head_of_family" | "owner" | "ownername" => {
                    add_uniq(&mut p.names, t.to_string(), 12)
                }
                "father_name" | "fathername" | "ownerfathername" => {
                    add_uniq(&mut p.fathers, t.to_string(), 8)
                }
                "address" | "presentaddress" | "permaddress" => {
                    add_uniq(&mut p.addrs, t.to_string(), 12)
                }
                _ => {}
            }
        }
        _ => {}
    }
}

fn detect_plan(q: &str) -> (&'static str, Vec<&'static str>) {
    let cands = detect(q);
    let label = if cands.as_slice() == ["gm"] {
        "email"
    } else if cands.as_slice() == ["ip"] {
        "ip"
    } else if cands.as_slice() == ["ifsc"] {
        "ifsc"
    } else if cands.as_slice() == ["pin"] {
        "pincode"
    } else if cands.as_slice() == ["ff"] {
        "free_fire_uid"
    } else if cands.as_slice() == ["imei"] {
        "imei"
    } else if cands.as_slice() == ["pak"] {
        "pak_cnic"
    } else if cands.as_slice() == ["pan", "pantogst"] {
        "pan"
    } else if cands.as_slice() == ["vehicle", "v2num"] {
        "vehicle"
    } else if cands.as_slice() == ["adh", "family"] {
        "aadhaar"
    } else if cands.contains(&"num") {
        "mobile"
    } else if cands.as_slice() == ["insta", "gst"] {
        "text"
    } else {
        "auto"
    };
    (label, cands)
}

struct FullAcc {
    done: std::collections::HashSet<String>,
    calls: i64,
    found_calls: i64,
    results: Vec<Value>,
    chain: Vec<Value>,
    ents: Ents,
    prof: Prof,
}

impl FullAcc {
    fn new() -> FullAcc {
        FullAcc {
            done: std::collections::HashSet::new(),
            calls: 0,
            found_calls: 0,
            results: Vec::new(),
            chain: Vec::new(),
            ents: Ents::default(),
            prof: Prof::default(),
        }
    }
}

fn note_look(acc: &mut FullAcc, hop: i64, svc: &'static str, q: &str, l: &Look) {
    acc.calls += 1;
    if l.found {
        acc.found_calls += 1;
    }
    let count = l.body["count"].as_i64().unwrap_or(0);
    acc.chain.push(json!({
        "hop": hop,
        "service": svc,
        "query": q,
        "found": l.found,
        "count": count
    }));
    if l.status == 200 {
        let data = l.body.get("data").cloned().unwrap_or(Value::Null);
        collect_ents(&data, "", &mut acc.ents);
        collect_prof(&data, "", &mut acc.prof);
    }
    acc.results.push(l.body.clone());
}

fn exec_round(app: &App, acc: &mut FullAcc, hop: i64, tasks: &[(&'static str, String)], max_calls: i64, raw: bool) {
    let mut batch: Vec<(&'static str, String)> = Vec::new();
    for (svc, q) in tasks {
        if acc.calls + (batch.len() as i64) >= max_calls {
            break;
        }
        let sig = format!("{}|{}", svc, q);
        if acc.done.contains(&sig) {
            continue;
        }
        acc.done.insert(sig);
        batch.push((*svc, q.clone()));
    }
    if batch.is_empty() {
        return;
    }
    let looks: Vec<Look> = thread::scope(|sc| {
        let mut handles = Vec::new();
        for (svc, q) in &batch {
            let svc = *svc;
            let q = q.clone();
            handles.push(sc.spawn(move || lookup(app, svc, &q, raw)));
        }
        let mut v = Vec::with_capacity(handles.len());
        for h in handles {
            match h.join() {
                Ok(l) => v.push(l),
                Err(_) => v.push(Look {
                    status: 500,
                    body: err("internal", "lookup thread failed"),
                    found: false,
                }),
            }
        }
        v
    });
    for ((svc, q), l) in batch.iter().zip(looks.iter()) {
        note_look(acc, hop, svc, q, l);
    }
}

fn next_chain_tasks(acc: &FullAcc) -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = Vec::new();
    let push = |svc: &'static str, q: &str, out: &mut Vec<(&'static str, String)>| {
        let sig = format!("{}|{}", svc, q);
        if !acc.done.contains(&sig) {
            out.push((svc, q.to_string()));
        }
    };
    let mut n = 0;
    for a in &acc.ents.aadhaars {
        if n >= 4 {
            break;
        }
        push("adh", a, &mut out);
        push("family", a, &mut out);
        n += 1;
    }
    let mut n = 0;
    for m in &acc.ents.mobiles {
        if n >= 6 {
            break;
        }
        let s1 = format!("num|{}", m);
        let s2 = format!("tc|{}", m);
        if acc.done.contains(&s1) && acc.done.contains(&s2) {
            continue;
        }
        push("num", m, &mut out);
        push("tc", m, &mut out);
        n += 1;
    }
    let mut n = 0;
    for v in &acc.ents.vehicles {
        if n >= 3 {
            break;
        }
        let s1 = format!("vehicle|{}", v);
        let s2 = format!("v2num|{}", v);
        if acc.done.contains(&s1) && acc.done.contains(&s2) {
            continue;
        }
        push("vehicle", v, &mut out);
        push("v2num", v, &mut out);
        n += 1;
    }
    let mut n = 0;
    for e in &acc.ents.emails {
        if n >= 2 {
            break;
        }
        push("gm", e, &mut out);
        n += 1;
    }
    let mut n = 0;
    for p in &acc.ents.pans {
        if n >= 2 {
            break;
        }
        let s1 = format!("pan|{}", p);
        let s2 = format!("pantogst|{}", p);
        if acc.done.contains(&s1) && acc.done.contains(&s2) {
            continue;
        }
        push("pan", p, &mut out);
        push("pantogst", p, &mut out);
        n += 1;
    }
    out
}

fn run_full(app: &App, key: &str, q_in: &str, depth: i64, max_calls: i64, raw: bool) -> (u16, Value) {
    let t0 = Instant::now();
    let mut q_use = q_in.trim().to_string();
    if !q_use.chars().all(|c| c.is_ascii_alphanumeric()) {
        if let Some(m) = norm_mobile(&q_use) {
            q_use = m;
        } else if let Some(a) = norm_aadhaar(&q_use) {
            q_use = a;
        } else if let Some(v) = norm_vehicle(&q_use) {
            q_use = v;
        } else if let Some(e) = norm_email(&q_use) {
            q_use = e;
        }
    } else if let Some(v) = norm_vehicle(&q_use) {
        q_use = v;
    }
    let q = q_use.as_str();
    let (label, prim) = detect_plan(q);
    let mut acc = FullAcc::new();

    let mut tasks: Vec<(&'static str, String)> = prim.iter().map(|s| (*s, q.to_string())).collect();
    // 919876543210 — could be an aadhaar OR a mobile with country code: try both
    let dq = dig_only(q);
    if dq == q && dq.len() == 12 && dq.starts_with("91") && matches!(dq.as_bytes()[2], b'6'..=b'9') {
        let m = dq[2..].to_string();
        tasks.push(("num", m.clone()));
        tasks.push(("tc", m.clone()));
        tasks.push(("osint", m));
    }
    // 09876543210 — 11 digits with leading 0
    if dq == q && dq.len() == 11 && dq.starts_with('0') && !tasks.iter().any(|(s, _)| *s == "num") {
        let m = dq[1..].to_string();
        tasks.push(("num", m.clone()));
        tasks.push(("tc", m.clone()));
        tasks.push(("osint", m));
    }
    exec_round(app, &mut acc, 0, &tasks, max_calls, raw);

    // fallback: e.g. 12-digit with 91 prefix or 0-prefixed mobile where primary found nothing
    if acc.found_calls == 0 {
        if let Some(m) = norm_mobile(q) {
            if m != q {
                let t2: Vec<(&'static str, String)> = vec![
                    ("num", m.clone()),
                    ("tc", m.clone()),
                    ("osint", m.clone()),
                ];
                exec_round(app, &mut acc, 0, &t2, max_calls, raw);
            }
        }
        if acc.found_calls == 0 {
            if let Some(a) = norm_aadhaar(q) {
                if a.replace(' ', "") != q {
                    let t3: Vec<(&'static str, String)> =
                        vec![("adh", a.clone()), ("family", a.clone())];
                    exec_round(app, &mut acc, 0, &t3, max_calls, raw);
                }
            }
        }
    }

    let mut hop = 1;
    while hop <= depth && acc.calls < max_calls {
        let tasks = next_chain_tasks(&acc);
        if tasks.is_empty() {
            break;
        }
        let before = acc.calls;
        exec_round(app, &mut acc, hop, &tasks, max_calls, raw);
        if acc.calls == before {
            break;
        }
        hop += 1;
    }

    let cl = charge(app, key, acc.calls, acc.found_calls);

    let mut out = json!({
        "ok": true,
        "mode": "full",
        "query": q,
        "type": label,
        "depth": depth,
        "found": acc.found_calls > 0,
        "services_run": acc.calls,
        "found_services": acc.found_calls,
        "took_ms": t0.elapsed().as_millis() as u64,
        "summary": {
            "names": acc.prof.names,
            "father_names": acc.prof.fathers,
            "addresses": acc.prof.addrs,
            "mobiles": acc.ents.mobiles,
            "aadhaars": acc.ents.aadhaars,
            "vehicles": acc.ents.vehicles,
            "emails": acc.ents.emails,
            "gstins": acc.ents.gstins,
            "pans": acc.ents.pans,
        },
        "chain": acc.chain,
        "results": acc.results,
    });
    if !cl.is_null() {
        out["credits_left"] = cl;
    }
    (200, out)
}

fn run_bulk(app: &App, key: &str, body: &str, raw: bool) -> (u16, Value) {
    let v: Value = match hosted_kit::serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => return jstatus(400, "bad_json", "Request body must be valid JSON"),
    };
    let arr = match v["queries"].as_array() {
        Some(a) => a,
        None => return jstatus(400, "bad_request", "Missing `queries` array"),
    };
    if arr.is_empty() {
        return jstatus(400, "bad_request", "`queries` is empty");
    }
    if arr.len() > 10 {
        return jstatus(400, "too_many", "Max 10 queries per bulk request");
    }
    enum Item {
        One(&'static str, String),
        Auto(String),
        Bad(String),
    }
    let mut items: Vec<Item> = Vec::new();
    for it in arr {
        let q = it["q"].as_str().or(it["query"].as_str()).unwrap_or("").trim().to_string();
        if q.is_empty() {
            items.push(Item::Bad("missing q".into()));
            continue;
        }
        if let Some(sname) = it["service"].as_str().filter(|s| !s.is_empty()) {
            match resolve_service(sname) {
                Some(s) => items.push(Item::One(s, q)),
                None => items.push(Item::Bad(format!("unknown service: {}", sname))),
            }
        } else {
            items.push(Item::Auto(q));
        }
    }

    let mut results: Vec<Value> = Vec::new();
    let mut calls = 0i64;
    let mut found_n = 0i64;
    for it in &items {
        match it {
            Item::Bad(m) => results.push(err("bad_request", m)),
            Item::One(svc, q) => {
                let l = lookup(app, svc, q, raw);
                calls += 1;
                if l.found {
                    found_n += 1;
                }
                results.push(l.body);
            }
            Item::Auto(q) => {
                let cands = detect(q);
                if cands.is_empty() {
                    results.push(err("bad_request", "could not detect type, pass `service`"));
                } else {
                    let svc = cands[0];
                    let l = lookup(app, svc, q, raw);
                    calls += 1;
                    if l.found {
                        found_n += 1;
                    }
                    results.push(l.body);
                }
            }
        }
    }
    let cl = charge(app, key, calls, found_n);
    let mut out = json!({"ok": true, "total": results.len(), "results": results});
    if !cl.is_null() {
        out["credits_left"] = cl;
    }
    (200, out)
}

fn api_entry(app: &App, method: &str, path: &str, qs: &[(String, String)], body: &str, hdrs: &[(String, String)]) -> (u16, Value) {
    // public (no key) routes under /v1
    if path == "/v1/health" || path == "/health" {
        let s = app.settings();
        return (200, json!({
            "ok": true,
            "service": "intelx-allinone",
            "brand": s["brand"],
            "services": SERVICES.len(),
            "time": now_secs(),
            "mode": "live"
        }));
    }
    if path == "/v1/services" || path == "/services" {
        let list: Vec<Value> = SERVICES
            .iter()
            .map(|s| json!({"service": s.id, "aliases": s.aliases, "param": s.param, "desc": s.desc}))
            .collect();
        return (200, json!({"ok": true, "count": list.len(), "services": list}));
    }

    let (mut key, mut key_source) = (String::new(), "");
    if let Some(k) = qget(qs, "key").or_else(|| qget(qs, "apikey")).or_else(|| qget(qs, "api_key")) {
        key = k;
        key_source = "query";
    } else if let Some(k) = hget(hdrs, "x-api-key") {
        key = k;
        key_source = "header";
    }
    // body key for bulk
    let mut body_val: Option<Value> = None;
    if path == "/v1/bulk" && method == "POST" {
        if let Ok(v) = hosted_kit::serde_json::from_str::<Value>(body) {
            if key.is_empty() {
                if let Some(k) = v["key"].as_str() {
                    key = k.to_string();
                    key_source = "body";
                }
            }
            body_val = Some(v);
        }
    }
    let _ = (key_source, body_val);
    if key.trim().is_empty() {
        return jstatus(401, "missing_key", "Missing API key. Pass ?key=YOUR_KEY or X-API-Key header.");
    }
    let key = key.trim().to_string();

    let key_entry = {
        let st = app.store.lock().unwrap();
        find_key(&st.val, &key)
    };
    let k = match key_entry {
        Some(k) => k,
        None => return jstatus(401, "invalid_key", "Invalid API key."),
    };
    if let Err(e) = key_status(&k) {
        return e;
    }
    if !rate_ok(app, &key) {
        return jstatus(429, "rate_limited", "Rate limit exceeded. Slow down or upgrade your plan.");
    }

    if path == "/v1/me" || path == "/v1/account" {
        return (200, {
            let mut v = key_view(&k);
            v["ok"] = json!(true);
            v
        });
    }

    let raw = qget(qs, "raw").map(|v| v == "1" || v == "true").unwrap_or(false);

    if path == "/v1/bulk" {
        if method != "POST" {
            return jstatus(405, "method_not_allowed", "Use POST /v1/bulk with JSON body");
        }
        return run_bulk(app, &key, body, raw);
    }

    let q = qget(qs, "q").or_else(|| qget(qs, "query")).or_else(|| qget(qs, "target")).unwrap_or_default();
    if q.trim().is_empty() {
        return jstatus(400, "missing_q", "Missing query parameter. Add &q=your_query");
    }

    if path == "/v1/full" || path == "/v1/chain" || path == "/v1/complete" || path == "/v1/lookup" {
        if !is_unlimited(&k) && k["credits"].as_i64().unwrap_or(0) <= 0 {
            return jstatus(402, "out_of_credits", "No credits left. Please buy a credits pack or upgrade.");
        }
        let depth = qget(qs, "depth").and_then(|v| v.parse::<i64>().ok()).unwrap_or(1).clamp(0, 2);
        let maxc = qget(qs, "max").and_then(|v| v.parse::<i64>().ok()).unwrap_or(20).clamp(4, 40);
        return run_full(app, &key, q.trim(), depth, maxc, raw);
    }

    if path == "/v1/query" || path == "/v1/auto" || path == "/v1/all" {
        let cands = detect(&q);
        if cands.is_empty() {
            return jstatus(400, "undetectable", "Could not detect query type. Use /v1/{service}?q=... instead.");
        }
        if !is_unlimited(&k) && k["credits"].as_i64().unwrap_or(0) <= 0 {
            return jstatus(402, "out_of_credits", "No credits left. Please buy a credits pack or upgrade.");
        }
        let run_all = path == "/v1/all" || qget(qs, "all").map(|v| v == "1" || v == "true").unwrap_or(false);
        if run_all {
            return run_multi(app, &key, q.trim(), &cands, raw);
        }
        // single best guess
        let l = lookup(app, cands[0], q.trim(), raw);
        let mut out = l.body;
        if out["ok"].as_bool() == Some(true) {
            out["detected"] = json!(cands);
            out["hint"] = json!("Add &all=1 to run every possible service for this query");
            let cl = charge(app, &key, 1, if l.found { 1 } else { 0 });
            if !cl.is_null() {
                out["credits_left"] = cl;
            }
        }
        return (l.status, out);
    }

    // /v1/{service}
    if !path.starts_with("/v1/") {
        return jstatus(404, "not_found", "Unknown endpoint");
    }
    let name = &path[4..];
    let svc = match resolve_service(name) {
        Some(s) => s,
        None => {
            return (
                404,
                json!({
                    "ok": false,
                    "error": {"code": "unknown_service", "message": format!("Unknown service: {}", name)},
                    "services": SERVICES.iter().map(|s| s.id).collect::<Vec<_>>()
                }),
            )
        }
    };
    if !is_unlimited(&k) && k["credits"].as_i64().unwrap_or(0) <= 0 {
        return jstatus(402, "out_of_credits", "No credits left. Please buy a credits pack or upgrade.");
    }
    run_lookup(app, &key, svc, q.trim(), raw)
}

// ---------------------------------------------------------------- orders

fn create_order(app: &App, body: &str) -> (u16, Value) {
    let v: Value = match hosted_kit::serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => return jstatus(400, "bad_json", "Invalid JSON"),
    };
    let plan_id = v["plan"].as_str().unwrap_or("").trim().to_string();
    let name = v["name"].as_str().unwrap_or("").trim().to_string();
    let contact = v["contact"].as_str().unwrap_or("").trim().to_string();
    let note = v["note"].as_str().unwrap_or("").trim().to_string();
    if name.is_empty() || contact.is_empty() {
        return jstatus(400, "bad_request", "Name and contact (email / telegram) are required");
    }
    if name.len() > 80 || contact.len() > 120 || note.len() > 300 {
        return jstatus(400, "bad_request", "Field too long");
    }
    let (plan, settings);
    {
        let st = app.store.lock().unwrap();
        let s = st.val["settings"].clone();
        let p = s["plans"].get(&plan_id).cloned();
        match p {
            Some(p) if p.is_object() => {
                plan = p;
                settings = s;
            }
            _ => return jstatus(400, "unknown_plan", "Unknown plan"),
        }
    }
    let id = format!("ord_{}", rand_hex(6));
    let order = json!({
        "id": id,
        "plan": plan_id,
        "plan_label": plan["label"],
        "price": plan["price"],
        "days": plan["days"],
        "credits": plan["credits"],
        "name": name,
        "contact": contact,
        "note": note,
        "txn": "",
        "status": "pending",
        "created_at": now_secs(),
        "reviewed_at": 0,
        "key": ""
    });
    {
        let mut st = app.store.lock().unwrap();
        if let Some(arr) = st.val["orders"].as_array_mut() {
            arr.push(order.clone());
        }
        st.save();
    }
    let mut o = order.clone();
    o["payment"] = json!({
        "upi_id": settings["upi_id"],
        "note": settings["pay_note"],
        "telegram": settings["telegram"],
        "amount": plan["price"]
    });
    (200, json!({"ok": true, "order": o}))
}

fn order_public(o: &Value) -> Value {
    json!({
        "id": o["id"],
        "plan": o["plan"],
        "plan_label": o["plan_label"],
        "price": o["price"],
        "name": o["name"],
        "contact": o["contact"],
        "note": o["note"],
        "txn": o["txn"],
        "status": o["status"],
        "created_at": o["created_at"],
        "created_at_utc": iso_date(o["created_at"].as_i64().unwrap_or(0)),
        "key": o["key"],
    })
}

// ---------------------------------------------------------------- admin

fn admin_auth(app: &App, qs: &[(String, String)], hdrs: &[(String, String)]) -> bool {
    if let Some(k) = hget(hdrs, "x-admin-key") {
        if k == app.admin_key {
            return true;
        }
    }
    if let Some(k) = qget(qs, "admin_key") {
        if k == app.admin_key {
            return true;
        }
    }
    false
}

fn issue_key(plan_id: &str, plan: &Value, owner: &str, note: &str, order_id: &str) -> Value {
    let days = plan["days"].as_i64().unwrap_or(0);
    let credits = plan["credits"].as_i64().unwrap_or(0);
    let unlimited = credits == 0;
    let expires_at = if days > 0 { now_secs() + days * 86400 } else { 0 };
    json!({
        "key": format!("ix_{}", rand_hex(16)),
        "plan": plan_id,
        "label": plan["label"],
        "unlimited": unlimited,
        "credits": if unlimited { 0 } else { credits },
        "expires_at": expires_at,
        "active": true,
        "owner": owner,
        "note": note,
        "order_id": order_id,
        "created_at": now_secs(),
        "total_calls": 0,
        "credits_used": 0,
        "last_used": 0
    })
}

fn admin_entry(app: &App, method: &str, path: &str, qs: &[(String, String)], body: &str, hdrs: &[(String, String)]) -> (u16, Value) {
    if !admin_auth(app, qs, hdrs) {
        return jstatus(401, "unauthorized", "Invalid admin key");
    }
    match (method, path) {
        ("GET", "/admin/api/overview") => {
            let st = app.store.lock().unwrap();
            let keys = st.val["keys"].as_array().cloned().unwrap_or_default();
            let orders = st.val["orders"].as_array().cloned().unwrap_or_default();
            let now = now_secs();
            let active: Vec<&Value> = keys
                .iter()
                .filter(|k| {
                    k["active"].as_bool().unwrap_or(false)
                        && (k["expires_at"].as_i64().unwrap_or(0) == 0 || k["expires_at"].as_i64().unwrap_or(0) > now)
                })
                .collect();
            let total_calls: i64 = keys.iter().map(|k| k["total_calls"].as_i64().unwrap_or(0)).sum();
            let pending = orders.iter().filter(|o| o["status"].as_str() == Some("pending")).count();
            let approved = orders.iter().filter(|o| o["status"].as_str() == Some("approved")).count();
            let revenue: i64 = orders
                .iter()
                .filter(|o| o["status"].as_str() == Some("approved"))
                .map(|o| o["price"].as_i64().unwrap_or(0))
                .sum();
            (200, json!({
                "ok": true,
                "keys_total": keys.len(),
                "keys_active": active.len(),
                "orders_total": orders.len(),
                "orders_pending": pending,
                "orders_approved": approved,
                "revenue_approved": revenue,
                "total_calls": total_calls,
                "time": now,
                "upstream_base": app.upstream_base,
            }))
        }
        ("GET", "/admin/api/keys") => {
            let st = app.store.lock().unwrap();
            let keys = st.val["keys"].as_array().cloned().unwrap_or_default();
            let mut out: Vec<Value> = keys.iter().map(|k| {
                let mut v = k.clone();
                v["expires_at_utc"] = json!(iso_date(k["expires_at"].as_i64().unwrap_or(0)));
                v
            }).collect();
            out.sort_by_key(|k| -k["created_at"].as_i64().unwrap_or(0));
            (200, json!({"ok": true, "count": out.len(), "keys": out}))
        }
        ("POST", "/admin/api/keys") => {
            let v: Value = match hosted_kit::serde_json::from_str(body) {
                Ok(v) => v,
                Err(_) => return jstatus(400, "bad_json", "Invalid JSON"),
            };
            let plan_id = v["plan"].as_str().unwrap_or("lifetime").to_string();
            let mut plan = {
                let st = app.store.lock().unwrap();
                st.val["settings"]["plans"].get(&plan_id).cloned()
            };
            if plan.is_none() {
                // custom plan
                plan = Some(json!({
                    "label": v["label"].as_str().unwrap_or("Custom"),
                    "price": 0,
                    "days": v["days"].as_i64().unwrap_or(0),
                    "credits": v["credits"].as_i64().unwrap_or(0)
                }));
            }
            let mut p = plan.unwrap();
            if let Some(cred) = v["credits"].as_i64() {
                p["credits"] = json!(cred);
            }
            if let Some(days) = v["days"].as_i64() {
                p["days"] = json!(days);
            }
            let owner = v["owner"].as_str().unwrap_or("").to_string();
            let note = v["note"].as_str().unwrap_or("").to_string();
            let k = issue_key(&plan_id, &p, &owner, &note, "");
            {
                let mut st = app.store.lock().unwrap();
                if let Some(arr) = st.val["keys"].as_array_mut() {
                    arr.push(k.clone());
                }
                st.save();
            }
            (200, json!({"ok": true, "key": k, "expires_at_utc": iso_date(k["expires_at"].as_i64().unwrap_or(0))}))
        }
        ("POST", "/admin/api/keys/update") => {
            let v: Value = match hosted_kit::serde_json::from_str(body) {
                Ok(v) => v,
                Err(_) => return jstatus(400, "bad_json", "Invalid JSON"),
            };
            let target = v["key"].as_str().unwrap_or("").to_string();
            let mut st = app.store.lock().unwrap();
            let now = now_secs();
            let mut found = None;
            if let Some(arr) = st.val["keys"].as_array_mut() {
                if let Some(k) = arr.iter_mut().find(|k| k["key"].as_str() == Some(target.as_str())) {
                    if let Some(a) = v["active"].as_bool() {
                        k["active"] = json!(a);
                    }
                    if let Some(c) = v["credits_set"].as_i64() {
                        k["credits"] = json!(c);
                        k["unlimited"] = json!(false);
                    }
                    if let Some(d) = v["credits_delta"].as_i64() {
                        let cur = k["credits"].as_i64().unwrap_or(0);
                        k["credits"] = json!((cur + d).max(0));
                        k["unlimited"] = json!(false);
                    }
                    if let Some(d) = v["extend_days"].as_i64() {
                        let cur = k["expires_at"].as_i64().unwrap_or(0);
                        let base = if cur > now { cur } else { now };
                        k["expires_at"] = json!(base + d * 86400);
                    }
                    if let Some(e) = v["set_expires_at"].as_i64() {
                        k["expires_at"] = json!(e);
                    }
                    if let Some(p) = v["plan"].as_str() {
                        k["plan"] = json!(p);
                    }
                    if let Some(p) = v["label"].as_str() {
                        k["label"] = json!(p);
                    }
                    if let Some(u) = v["unlimited"].as_bool() {
                        k["unlimited"] = json!(u);
                    }
                    if let Some(n) = v["note"].as_str() {
                        k["note"] = json!(n);
                    }
                    found = Some(k.clone());
                }
            }
            st.save();
            match found {
                Some(k) => (200, json!({"ok": true, "key": k, "expires_at_utc": iso_date(k["expires_at"].as_i64().unwrap_or(0))})),
                None => jstatus(404, "not_found", "Key not found"),
            }
        }
        ("POST", "/admin/api/keys/delete") => {
            let v: Value = match hosted_kit::serde_json::from_str(body) {
                Ok(v) => v,
                Err(_) => return jstatus(400, "bad_json", "Invalid JSON"),
            };
            let target = v["key"].as_str().unwrap_or("").to_string();
            let mut st = app.store.lock().unwrap();
            let mut removed = false;
            if let Some(arr) = st.val["keys"].as_array_mut() {
                let before = arr.len();
                arr.retain(|k| k["key"].as_str() != Some(target.as_str()));
                removed = arr.len() != before;
            }
            st.save();
            if removed {
                (200, json!({"ok": true}))
            } else {
                jstatus(404, "not_found", "Key not found")
            }
        }
        ("GET", "/admin/api/orders") => {
            let st = app.store.lock().unwrap();
            let mut orders = st.val["orders"].as_array().cloned().unwrap_or_default();
            orders.sort_by_key(|o| -o["created_at"].as_i64().unwrap_or(0));
            for o in orders.iter_mut() {
                o["created_at_utc"] = json!(iso_date(o["created_at"].as_i64().unwrap_or(0)));
            }
            (200, json!({"ok": true, "count": orders.len(), "orders": orders}))
        }
        ("POST", "/admin/api/orders/approve") => {
            let v: Value = match hosted_kit::serde_json::from_str(body) {
                Ok(v) => v,
                Err(_) => return jstatus(400, "bad_json", "Invalid JSON"),
            };
            let oid = v["id"].as_str().unwrap_or("").to_string();
            let mut st = app.store.lock().unwrap();
            let settings = st.val["settings"].clone();
            let orders_len = st.val["orders"].as_array().map(|a| a.len()).unwrap_or(0);
            let mut target_idx: Option<usize> = None;
            if let Some(arr) = st.val["orders"].as_array() {
                for (i, o) in arr.iter().enumerate() {
                    if o["id"].as_str() == Some(oid.as_str()) {
                        target_idx = Some(i);
                        break;
                    }
                }
            }
            let _ = orders_len;
            let idx = match target_idx {
                Some(i) => i,
                None => return jstatus(404, "not_found", "Order not found"),
            };
            let order = st.val["orders"][idx].clone();
            if order["status"].as_str() == Some("approved") {
                return (200, json!({"ok": true, "already": true, "order": order, "key": order["key"]}));
            }
            let plan_id = order["plan"].as_str().unwrap_or("lifetime").to_string();
            let plan = settings["plans"].get(&plan_id).cloned().unwrap_or_else(|| {
                json!({"label": order["plan_label"], "price": order["price"], "days": order["days"], "credits": order["credits"]})
            });
            let owner = format!("{} / {}", order["name"].as_str().unwrap_or(""), order["contact"].as_str().unwrap_or(""));
            let k = issue_key(&plan_id, &plan, &owner, &format!("order {}", oid), &oid);
            if let Some(arr) = st.val["keys"].as_array_mut() {
                arr.push(k.clone());
            }
            st.val["orders"][idx]["status"] = json!("approved");
            st.val["orders"][idx]["reviewed_at"] = json!(now_secs());
            st.val["orders"][idx]["key"] = json!(k["key"]);
            st.save();
            (200, json!({"ok": true, "order": st.val["orders"][idx].clone(), "key": k}))
        }
        ("POST", "/admin/api/orders/reject") => {
            let v: Value = match hosted_kit::serde_json::from_str(body) {
                Ok(v) => v,
                Err(_) => return jstatus(400, "bad_json", "Invalid JSON"),
            };
            let oid = v["id"].as_str().unwrap_or("").to_string();
            let mut st = app.store.lock().unwrap();
            let mut done = false;
            if let Some(arr) = st.val["orders"].as_array_mut() {
                if let Some(o) = arr.iter_mut().find(|o| o["id"].as_str() == Some(oid.as_str())) {
                    o["status"] = json!("rejected");
                    o["reviewed_at"] = json!(now_secs());
                    done = true;
                }
            }
            st.save();
            if done {
                (200, json!({"ok": true}))
            } else {
                jstatus(404, "not_found", "Order not found")
            }
        }
        ("GET", "/admin/api/settings") => {
            let st = app.store.lock().unwrap();
            (200, json!({"ok": true, "settings": st.val["settings"]}))
        }
        ("POST", "/admin/api/settings") => {
            let v: Value = match hosted_kit::serde_json::from_str(body) {
                Ok(v) => v,
                Err(_) => return jstatus(400, "bad_json", "Invalid JSON"),
            };
            let mut st = app.store.lock().unwrap();
            let s = &mut st.val["settings"];
            for field in ["brand", "upi_id", "pay_note", "telegram"] {
                if let Some(x) = v[field].as_str() {
                    s[field] = json!(x);
                }
            }
            for field in ["auto_approve", "charge_failed"] {
                if let Some(x) = v[field].as_bool() {
                    s[field] = json!(x);
                }
            }
            if let Some(x) = v["rate_limit_per_min"].as_i64() {
                s["rate_limit_per_min"] = json!(x);
            }
            if let Some(plans) = v["plans"].as_object() {
                for (pid, pv) in plans {
                    if !pv.is_object() {
                        continue;
                    }
                    let entry = &mut s["plans"][pid];
                    if entry.is_null() {
                        s["plans"][pid] = json!({});
                    }
                    let entry = &mut s["plans"][pid];
                    for f in ["label", "desc"] {
                        if let Some(x) = pv[f].as_str() {
                            entry[f] = json!(x);
                        }
                    }
                    for f in ["price", "days", "credits"] {
                        if let Some(x) = pv[f].as_i64() {
                            entry[f] = json!(x);
                        }
                    }
                    if let Some(x) = pv["popular"].as_bool() {
                        entry["popular"] = json!(x);
                    }
                }
            }
            st.save();
            (200, json!({"ok": true, "settings": st.val["settings"]}))
        }
        _ => jstatus(404, "not_found", "Unknown admin endpoint"),
    }
}

// ---------------------------------------------------------------- html helpers

fn render_services_grid() -> String {
    let mut out = String::new();
    for s in SERVICES {
        out.push_str(&format!(
            "<div class=\"svc\"><div class=\"svc-id\">{}</div><div class=\"svc-d\">{}</div><div class=\"svc-p\">q = {}</div></div>",
            s.id,
            html_escape(s.desc),
            html_escape(s.param)
        ));
    }
    out
}

fn render_services_table() -> String {
    let mut out = String::new();
    for s in SERVICES {
        out.push_str(&format!(
            "<tr><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
            s.id,
            html_escape(s.param),
            html_escape(s.desc),
            html_escape(s.aliases)
        ));
    }
    out
}

fn render_pricing(settings: &Value) -> String {
    let mut out = String::new();
    if let Some(plans) = settings["plans"].as_object() {
        for (id, p) in plans {
            let label = p["label"].as_str().unwrap_or(id);
            let price = p["price"].as_i64().unwrap_or(0);
            let days = p["days"].as_i64().unwrap_or(0);
            let credits = p["credits"].as_i64().unwrap_or(0);
            let desc = p["desc"].as_str().unwrap_or("");
            let popular = p["popular"].as_bool().unwrap_or(false);
            let tag = if popular { "<div class=\"tag\">POPULAR</div>" } else { "" };
            let meta = if credits > 0 {
                format!("{} successful lookups", credits)
            } else if days > 0 {
                format!("Unlimited for {} days", days)
            } else {
                "Unlimited · never expires".to_string()
            };
            let cls = if popular { "plan popular" } else { "plan" };
            out.push_str(&format!(
                "<div class=\"{cls}\">{tag}<div class=\"plan-name\">{}</div><div class=\"plan-price\"><span>&#8377;</span>{}</div><div class=\"plan-meta\">{}</div><div class=\"plan-desc\">{}</div><button class=\"btn buy\" onclick=\"openBuy('{}')\">Buy {}</button></div>",
                html_escape(label),
                price,
                html_escape(&meta),
                html_escape(desc),
                html_escape(id),
                html_escape(label)
            ));
        }
    }
    out
}

fn template_replace(tpl: &str, pairs: &[(&str, &str)]) -> String {
    let mut s = tpl.to_string();
    for (k, v) in pairs {
        s = s.replace(k, v);
    }
    s
}

// ---------------------------------------------------------------- http

fn send(req: Request, status: u16, ctype: &str, body: String) {
    let h1 = Header::from_bytes(&b"Content-Type"[..], ctype.as_bytes()).unwrap();
    let h2 = Header::from_bytes(&b"Access-Control-Allow-Origin"[..], &b"*"[..]).unwrap();
    let h3 = Header::from_bytes(&b"Access-Control-Allow-Headers"[..], &b"Content-Type, X-API-Key, X-Admin-Key"[..]).unwrap();
    let h4 = Header::from_bytes(&b"Access-Control-Allow-Methods"[..], &b"GET, POST, OPTIONS"[..]).unwrap();
    let h5 = Header::from_bytes(&b"Cache-Control"[..], &b"no-store"[..]).unwrap();
    let resp = Response::from_string(body)
        .with_status_code(tiny_http::StatusCode(status as u16))
        .with_header(h1)
        .with_header(h2)
        .with_header(h3)
        .with_header(h4)
        .with_header(h5);
    let _ = req.respond(resp);
}

fn send_json(req: Request, status: u16, v: &Value) {
    send(req, status, "application/json; charset=utf-8", v.to_string());
}

fn handle(mut req: Request, app: Arc<App>) {
    let method = req.method().as_str().to_uppercase();
    let url = req.url().to_string();
    let headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .map(|h| {
            (
                format!("{}", h.field).to_ascii_lowercase().replace('_', "-"),
                h.value.as_str().to_string(),
            )
        })
        .collect();
    let (path, qstr) = match url.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (url.clone(), String::new()),
    };
    let qs = parse_query(&qstr);
    let mut body = String::new();
    let _ = req.as_reader().read_to_string(&mut body);

    if method == "OPTIONS" {
        send(req, 204, "text/plain", String::new());
        return;
    }

    // ---------- pages
    if method == "GET" || method == "HEAD" {
        if path == "/" {
            let s = app.settings();
            let tpl = include_str!("web/landing.html");
            let html = template_replace(
                tpl,
                &[
                    ("{{BRAND}}", &html_escape(s["brand"].as_str().unwrap_or("IntelX Hub"))),
                    ("{{PRICING}}", &render_pricing(&s)),
                    ("{{SERVICES}}", &render_services_grid()),
                    ("{{SERVICE_COUNT}}", &SERVICES.len().to_string()),
                    ("{{PAYNOTE}}", &html_escape(s["pay_note"].as_str().unwrap_or(""))),
                ],
            );
            send(req, 200, "text/html; charset=utf-8", html);
            return;
        }
        if path == "/docs" || path == "/documentation" {
            let s = app.settings();
            let tpl = include_str!("web/docs.html");
            let html = template_replace(
                tpl,
                &[
                    ("{{BRAND}}", &html_escape(s["brand"].as_str().unwrap_or("IntelX Hub"))),
                    ("{{SERVICE_COUNT}}", &SERVICES.len().to_string()),
                    ("{{SERVICES_TABLE}}", &render_services_table()),
                ],
            );
            send(req, 200, "text/html; charset=utf-8", html);
            return;
        }
        if path == "/admin" || path == "/admin/" {
            let tpl = include_str!("web/admin.html");
            send(req, 200, "text/html; charset=utf-8", tpl.to_string());
            return;
        }
        if path.starts_with("/order/") {
            let tpl = include_str!("web/order.html");
            send(req, 200, "text/html; charset=utf-8", tpl.to_string());
            return;
        }
        if path == "/api/plans" {
            let s = app.settings();
            send_json(req, 200, &json!({
                "ok": true,
                "brand": s["brand"],
                "upi_id": s["upi_id"],
                "telegram": s["telegram"],
                "pay_note": s["pay_note"],
                "plans": s["plans"]
            }));
            return;
        }
        if path == "/api/order" {
            let id = qget(&qs, "id").unwrap_or_default();
            let found = {
                let st = app.store.lock().unwrap();
                let s = st.val["settings"].clone();
                st.val["orders"]
                    .as_array()
                    .and_then(|a| a.iter().find(|o| o["id"].as_str() == Some(id.as_str())).cloned())
                    .map(|o| {
                        json!({
                            "ok": true,
                            "order": order_public(&o),
                            "payment": {"upi_id": s["upi_id"], "note": s["pay_note"], "telegram": s["telegram"]}
                        })
                    })
            };
            match found {
                Some(v) => send_json(req, 200, &v),
                None => send_json(req, 404, &err("not_found", "Order not found")),
            }
            return;
        }
    }

    if method == "POST" && path == "/api/order" {
        let (st, v) = create_order(&app, &body);
        send_json(req, st, &v);
        return;
    }
    if method == "POST" && path == "/api/order/txn" {
        let v: Value = match hosted_kit::serde_json::from_str(&body) {
            Ok(v) => v,
            Err(_) => {
                send_json(req, 400, &err("bad_json", "Invalid JSON"));
                return;
            }
        };
        let id = v["id"].as_str().unwrap_or("").to_string();
        let txn = v["txn"].as_str().unwrap_or("").trim().to_string();
        if txn.is_empty() || txn.len() > 120 {
            send_json(req, 400, &err("bad_request", "Enter a valid transaction id"));
            return;
        }
        let mut st = app.store.lock().unwrap();
        let mut ok = false;
        if let Some(arr) = st.val["orders"].as_array_mut() {
            if let Some(o) = arr.iter_mut().find(|o| o["id"].as_str() == Some(id.as_str())) {
                if o["status"].as_str() == Some("pending") {
                    o["txn"] = json!(txn);
                    ok = true;
                }
            }
        }
        st.save();
        if ok {
            send_json(req, 200, &json!({"ok": true}));
        } else {
            send_json(req, 404, &err("not_found", "Order not found or already processed"));
        }
        return;
    }

    if path.starts_with("/admin/api/") {
        let (st, v) = admin_entry(&app, &method, &path, &qs, &body, &headers);
        send_json(req, st, &v);
        return;
    }

    if path.starts_with("/v1/") || path == "/v1" {
        if method != "GET" && method != "POST" {
            send_json(req, 405, &err("method_not_allowed", "Use GET or POST"));
            return;
        }
        if path == "/v1" {
            send_json(req, 200, &json!({
                "ok": true,
                "name": "IntelX all-in-one API",
                "endpoints": ["GET /v1/full?key=&q= (auto chain: any input -> all linked info)", "GET /v1/{service}?key=&q=", "GET /v1/query?key=&q=", "GET /v1/query?key=&q=&all=1", "POST /v1/bulk", "GET /v1/me?key=", "GET /v1/services", "GET /v1/health"],
                "services": SERVICES.len()
            }));
            return;
        }
        let (st, v) = api_entry(&app, &method, &path, &qs, &body, &headers);
        send_json(req, st, &v);
        return;
    }

    send_json(req, 404, &err("not_found", "Not found"));
}

fn main() {
    let port: u16 = std::env::var("PORT").ok().and_then(|s| s.parse().ok()).unwrap_or(8080);
    let app = Arc::new(App::new());
    let server = match Server::http(("0.0.0.0", port)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to bind {}: {}", port, e);
            return;
        }
    };
    eprintln!("intelx-allinone listening on :{}", port);
    for req in server.incoming_requests() {
        if app.inflight.load(Ordering::Relaxed) > 64 {
            send(req, 503, "application/json; charset=utf-8", err("busy", "Server busy, retry").to_string());
            continue;
        }
        app.inflight.fetch_add(1, Ordering::Relaxed);
        let a = app.clone();
        thread::spawn(move || {
            handle(req, a.clone());
            a.inflight.fetch_sub(1, Ordering::Relaxed);
        });
    }
}
