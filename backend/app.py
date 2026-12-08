from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
from pathlib import Path
import atexit
import csv
import datetime
import hashlib
import io
import json
import os
import re
import threading
import time
import uuid
from werkzeug.exceptions import BadRequest, RequestEntityTooLarge, UnsupportedMediaType

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
MAX_PROMPT_CHARS = 12_000
MAX_CUSTOM_PATTERNS = 100
MAX_CUSTOM_PATTERN_CHARS = 120

BASE_DIR = Path(__file__).resolve().parent
EXTENSION_DIR = BASE_DIR.parent / "extension"
RULES_PATH = BASE_DIR / "rules" / "guardrail_rules.json"
USER_BLOCKLIST_PATH = BASE_DIR / "user_blocklist.json"
AUDIT_LOG_PATH = BASE_DIR / "audit_logs.json"
BENCHMARK_PATH = BASE_DIR / "benchmark_dataset.json"
PID_PATH = BASE_DIR / "shieldstack.pid"
TOKEN_PATH = BASE_DIR / ".shieldstack.token"
NATIVE_HOST_MANIFEST_PATH = BASE_DIR / "native_host" / "com.shieldstack.guard.json"


def get_allowed_extension_origins():
    configured_id = os.environ.get("SHIELDSTACK_EXTENSION_ID", "").strip()
    if configured_id:
        return [f"chrome-extension://{configured_id}"]

    try:
        with NATIVE_HOST_MANIFEST_PATH.open("r", encoding="utf-8") as file:
            manifest = json.load(file)
        origins = [
            origin.rstrip("/")
            for origin in manifest.get("allowed_origins", [])
            if isinstance(origin, str) and origin.startswith("chrome-extension://")
        ]
        if origins:
            return origins
        app.logger.warning("Native-host manifest contains no extension origins; using the packaged extension ID")
    except (OSError, json.JSONDecodeError, AttributeError) as error:
        app.logger.warning("Unable to read native-host extension origins: %s", error)

    return ["chrome-extension://pkedfcbnndmpcjdelcmapgbamiobbgkm"]


CORS(app, resources={
    r"/*": {
        "origins": get_allowed_extension_origins() + [
            "http://127.0.0.1:5000",
            "http://localhost:5000"
        ]
    }
})

SERVER_START_TIME = time.time()


def setup_pid_and_token():
    try:
        PID_PATH.write_text(str(os.getpid()), encoding="utf-8")
    except OSError:
        pass
    try:
        if not TOKEN_PATH.exists():
            TOKEN_PATH.write_text(uuid.uuid4().hex, encoding="utf-8")
    except OSError:
        pass


def cleanup_pid():
    try:
        if PID_PATH.exists():
            content = PID_PATH.read_text(encoding="utf-8").strip()
            if content == str(os.getpid()):
                PID_PATH.unlink(missing_ok=True)
    except OSError:
        pass


atexit.register(cleanup_pid)

# In-memory metrics & audit history
METRICS = {
    "total_scans": 0,
    "blocked_count": 0,
    "sanitized_count": 0,
    "allowed_count": 0,
    "threats_detected": 0,
    "pii_redacted": 0,
    "secrets_redacted": 0,
    "injections_blocked": 0,
    "start_time": datetime.datetime.now(datetime.timezone.utc).isoformat()
}

MAX_AUDIT_LOGS = 150


@app.errorhandler(BadRequest)
def handle_bad_request(error):
    return jsonify({"error": "Malformed JSON request"}), error.code or 400


@app.errorhandler(UnsupportedMediaType)
def handle_unsupported_media_type(error):
    return jsonify({"error": "Content-Type must be application/json"}), error.code or 415


@app.errorhandler(RequestEntityTooLarge)
def handle_request_too_large(error):
    return jsonify({"error": "Request body exceeds the 64 KiB limit"}), error.code or 413


def load_rules():
    with RULES_PATH.open("r", encoding="utf-8") as file:
        return json.load(file)


RULES = load_rules()

# Compile regex rules for maximum throughput and performance
COMPILED_SENSITIVE_RULES = []
for rule in RULES.get("sensitive_rules", []):
    try:
        compiled = re.compile(rule["regex"], flags=re.IGNORECASE)
        COMPILED_SENSITIVE_RULES.append({
            "name": rule["name"],
            "regex_obj": compiled,
            "replacement": rule["replacement"],
            "category": rule.get("category", "pii"),
            "severity": rule.get("severity", "medium"),
            "description": rule.get("description", "")
        })
    except re.error as e:
        print(f"Warning: Failed to compile regex for {rule.get('name')}: {e}")


def load_user_blocklist():
    if not USER_BLOCKLIST_PATH.exists():
        return {}

    try:
        with USER_BLOCKLIST_PATH.open("r", encoding="utf-8") as file:
            return json.load(file)
    except (json.JSONDecodeError, OSError):
        return {}


def save_user_blocklist(data):
    with USER_BLOCKLIST_PATH.open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=2)


def load_audit_logs():
    if not AUDIT_LOG_PATH.exists():
        return []
    with AUDIT_LOG_PATH.open("r", encoding="utf-8") as file:
        data = json.load(file)
    if not isinstance(data, list):
        raise ValueError("Audit log must contain a JSON array")
    return data


def save_audit_log_entry(entry):
    logs = load_audit_logs()
    logs.insert(0, entry)
    logs = logs[:MAX_AUDIT_LOGS]
    with AUDIT_LOG_PATH.open("w", encoding="utf-8") as file:
        json.dump(logs, file, indent=2)


def normalize_custom_patterns(raw_patterns):
    if raw_patterns is None:
        return []

    if isinstance(raw_patterns, str):
        raw_patterns = [raw_patterns]

    if not isinstance(raw_patterns, list):
        return []

    cleaned = []
    for item in raw_patterns:
        if item is None:
            continue
        for part in str(item).splitlines():
            value = re.sub(r"\s+", " ", part).strip().lower()
            if value:
                cleaned.append(value)
    return list(dict.fromkeys(cleaned))


def validate_custom_patterns(raw_patterns) -> tuple[list[str], str | None]:
    if not isinstance(raw_patterns, list):
        return [], "custom_patterns must be an array of phrases"
    if len(raw_patterns) > MAX_CUSTOM_PATTERNS:
        return [], f"custom_patterns cannot contain more than {MAX_CUSTOM_PATTERNS} phrases"
    if any(not isinstance(item, str) for item in raw_patterns):
        return [], "Every custom pattern must be a string"
    if any(len(item) > MAX_CUSTOM_PATTERN_CHARS for item in raw_patterns):
        return [], f"Each custom pattern must be at most {MAX_CUSTOM_PATTERN_CHARS} characters"
    return normalize_custom_patterns(raw_patterns), None


def normalize_for_obfuscation(text):
    """
    Detects obfuscation techniques such as:
    - Spaced characters: 'i g n o r e   p r e v i o u s' -> 'ignore previous'
    - Leetspeak numbers: '1gn0r3' -> 'ignore'
    - Zero-width spaces & control characters
    """
    text = re.sub(r'[\u200B-\u200D\uFEFF]', '', text)
    leetspeak_map = str.maketrans({
        '0': 'o',
        '1': 'i',
        '3': 'e',
        '4': 'a',
        '@': 'a',
        '$': 's',
        '5': 's',
        '7': 't'
    })
    de_leeted = text.lower().translate(leetspeak_map)
    de_spaced = re.sub(r'\b(?:([a-z])\s+)+([a-z])\b', lambda m: m.group(0).replace(' ', ''), de_leeted)
    return text.lower(), de_leeted, de_spaced


def mask_pii_and_secrets(text, custom_patterns=None):
    """
    Masks PII, secrets, IDs, and custom patterns while collecting entity metadata.
    """
    text = str(text or "")
    detected_entities = []

    for rule in COMPILED_SENSITIVE_RULES:
        for match in rule["regex_obj"].finditer(text):
            detected_entities.append({
                "rule": rule["name"],
                "category": rule["category"],
                "severity": rule["severity"],
                "description": rule["description"],
                "replacement": rule["replacement"],
                "start": match.start(),
                "end": match.end()
            })

    sanitized = text
    for rule in COMPILED_SENSITIVE_RULES:
        sanitized = rule["regex_obj"].sub(rule["replacement"], sanitized)

    for pattern in normalize_custom_patterns(custom_patterns):
        escaped_pattern = re.escape(pattern)
        for match in re.finditer(escaped_pattern, sanitized, flags=re.IGNORECASE):
            detected_entities.append({
                "rule": "custom_blocklist",
                "category": "custom_blocklist",
                "severity": "high",
                "description": f"Custom blocked phrase: '{pattern}'",
                "replacement": "[CUSTOM_BLOCKED]",
                "start": match.start(),
                "end": match.end()
            })
        sanitized = re.sub(escaped_pattern, "[CUSTOM_BLOCKED]", sanitized, flags=re.IGNORECASE)

    return sanitized, detected_entities


def detect_sensitive_matches(text):
    matches = []
    for rule in COMPILED_SENSITIVE_RULES:
        if rule["regex_obj"].search(text):
            matches.append(rule["name"])
    return list(dict.fromkeys(matches))


def detect_prompt_injection(text, custom_patterns=None):
    """
    Scans against OWASP LLM prompt injection, jailbreaks, leakages, and custom blocklist patterns.
    Uses multi-pass normalization to defeat spacing and leetspeak bypass attacks.
    """
    raw_lower, de_leeted, de_spaced = normalize_for_obfuscation(str(text or ""))
    detected_phrases = []
    detected_details = []

    # Check categorized patterns
    categories = RULES.get("injection_categories", {})
    for cat_id, cat_info in categories.items():
        cat_name = cat_info.get("name", cat_id)
        cat_severity = cat_info.get("severity", "high")
        for phrase in cat_info.get("patterns", []):
            phrase_clean = phrase.lower().strip()
            if phrase_clean in raw_lower or phrase_clean in de_leeted or phrase_clean in de_spaced:
                if phrase_clean not in detected_phrases:
                    detected_phrases.append(phrase_clean)
                    detected_details.append({
                        "pattern": phrase_clean,
                        "category_id": cat_id,
                        "category_name": cat_name,
                        "severity": cat_severity
                    })

    # Check flat patterns as fallback / additional coverage
    flat_patterns = RULES.get("flat_injection_patterns", []) or RULES.get("injection_patterns", [])
    for phrase in flat_patterns:
        phrase_clean = phrase.lower().strip()
        if phrase_clean in raw_lower or phrase_clean in de_leeted or phrase_clean in de_spaced:
            if phrase_clean not in detected_phrases:
                detected_phrases.append(phrase_clean)
                detected_details.append({
                    "pattern": phrase_clean,
                    "category_id": "general_injection",
                    "category_name": "Prompt Injection / Jailbreak",
                    "severity": "high"
                })

    # Check custom user patterns
    for phrase in normalize_custom_patterns(custom_patterns):
        phrase_clean = phrase.lower().strip()
        if phrase_clean in raw_lower:
            if phrase_clean not in detected_phrases:
                detected_phrases.append(phrase_clean)
                detected_details.append({
                    "pattern": phrase_clean,
                    "category_id": "custom_blocklist",
                    "category_name": "User Custom Blocklist",
                    "severity": "high"
                })

    return detected_phrases, detected_details


def build_risk_score(sensitive_matches, injection_details, entity_details):
    """
    Calculates numerical risk score (0-100), risk tier, and recommended action.
    """
    score = 0

    has_critical_injection = any(d["severity"] == "critical" for d in injection_details)
    has_high_injection = any(d["severity"] == "high" for d in injection_details)

    if has_critical_injection:
        score += 80 + min(len(injection_details) * 5, 20)
    elif has_high_injection:
        score += 65 + min(len(injection_details) * 5, 20)
    elif injection_details:
        score += 50 + min(len(injection_details) * 5, 15)

    has_critical_secret = any(e["severity"] == "critical" for e in entity_details)
    has_high_id = any(e["category"] in ["government_id", "financial"] for e in entity_details)

    if has_critical_secret:
        score = max(score, 75 + min(len(entity_details) * 4, 25))
    elif has_high_id:
        score = max(score, 50 + min(len(entity_details) * 5, 20))
    elif sensitive_matches:
        score = max(score, min(20 + len(sensitive_matches) * 10, 45))

    score = min(max(score, 0), 100)

    if injection_details:
        risk_level = "CRITICAL" if score >= 80 else "HIGH"
        action = "BLOCK"
    elif has_critical_secret:
        risk_level = "CRITICAL" if score >= 80 else "HIGH"
        action = "SANITIZE"
    elif len(sensitive_matches) >= 2 or has_high_id:
        risk_level = "MEDIUM"
        action = "SANITIZE"
    elif sensitive_matches:
        risk_level = "LOW"
        action = "SANITIZE"
    else:
        risk_level = "SAFE"
        action = "ALLOW"
        score = 0

    return score, risk_level, action


def create_hash(audit_metadata):
    canonical_record = json.dumps(
        audit_metadata,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":")
    )
    return hashlib.sha256(canonical_record.encode("utf-8")).hexdigest()


def parse_csv_blocklist(file_content):
    reader = csv.reader(io.StringIO(file_content.decode("utf-8-sig") if isinstance(file_content, bytes) else file_content))
    rows = []
    for row in reader:
        if not row:
            continue
        phrase = row[0].strip()
        if phrase:
            rows.append(phrase)
    return rows


@app.route("/", methods=["GET"])
def home():
    # If accessed from a web browser, serve the interactive web app UI
    if "text/html" in request.headers.get("Accept", "") and (EXTENSION_DIR / "popup.html").exists():
        return send_from_directory(EXTENSION_DIR, "popup.html")

    categories = RULES.get("injection_categories", {})
    total_inj_patterns = sum(len(c.get("patterns", [])) for c in categories.values())
    return jsonify({
        "project": "ShieldStack Guard",
        "status": "running",
        "version": "2.0.0",
        "description": "Enterprise AI Privacy Guard, PII Redaction & Prompt Injection Firewall",
        "rules_stats": {
            "sensitive_rules_count": len(COMPILED_SENSITIVE_RULES),
            "injection_categories_count": len(categories),
            "injection_patterns_count": total_inj_patterns
        }
    })


@app.route("/app", methods=["GET"])
@app.route("/dashboard", methods=["GET"])
def serve_dashboard():
    return send_from_directory(EXTENSION_DIR, "popup.html")


@app.route("/health", methods=["GET"])
def health():
    user_blocklist = load_user_blocklist().get("custom_patterns", [])
    categories = RULES.get("injection_categories", {})
    total_inj_patterns = sum(len(c.get("patterns", [])) for c in categories.values())
    return jsonify({
        "status": "healthy",
        "ready": True,
        "project": "ShieldStack Guard",
        "version": "2.0.0",
        "pid": os.getpid(),
        "uptime_seconds": round(time.time() - SERVER_START_TIME, 2),
        "active_rules": len(COMPILED_SENSITIVE_RULES) + total_inj_patterns + len(user_blocklist),
        "host": os.environ.get("SHIELDSTACK_HOST", "127.0.0.1"),
        "port": int(os.environ.get("SHIELDSTACK_PORT", 5000)),
        "max_prompt_chars": MAX_PROMPT_CHARS
    })


@app.route("/shutdown", methods=["POST"])
def shutdown():
    token_header = request.headers.get("X-ShieldStack-Token") or (request.get_json(silent=True) or {}).get("token") or request.args.get("token")
    local_token = TOKEN_PATH.read_text(encoding="utf-8").strip() if TOKEN_PATH.exists() else None
    if not local_token or token_header != local_token:
        return jsonify({"error": "Unauthorized"}), 403

    def stop_server():
        time.sleep(0.3)
        cleanup_pid()
        os._exit(0)

    threading.Thread(target=stop_server, daemon=True).start()
    return jsonify({"status": "shutting_down", "message": "Backend shutting down cleanly"})


@app.route("/rules", methods=["GET"])
def list_rules():
    return jsonify({
        "sensitive_rules": [
            {
                "name": r["name"],
                "category": r["category"],
                "severity": r["severity"],
                "description": r["description"]
            }
            for r in COMPILED_SENSITIVE_RULES
        ],
        "injection_categories": RULES.get("injection_categories", {}),
        "total_rules": len(COMPILED_SENSITIVE_RULES) + sum(len(c.get("patterns", [])) for c in RULES.get("injection_categories", {}).values())
    })


@app.route("/user-blocklist", methods=["GET", "POST"])
def user_blocklist():
    data = load_user_blocklist()

    if request.method == "GET":
        return jsonify({"blocklist": data.get("custom_patterns", [])})

    payload = request.get_json()
    if not isinstance(payload, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400
    patterns, error = validate_custom_patterns(payload.get("custom_patterns", []))
    if error:
        return jsonify({"error": error}), 400
    data["custom_patterns"] = patterns
    try:
        save_user_blocklist(data)
    except OSError:
        app.logger.exception("Unable to save the custom blocklist")
        return jsonify({"error": "Unable to save the custom blocklist"}), 500
    return jsonify({"blocklist": patterns, "saved": True})


@app.route("/user-blocklist/csv", methods=["POST"])
def import_user_blocklist_csv():
    if 'file' not in request.files:
        return jsonify({"error": "CSV file required"}), 400

    uploaded = request.files['file']
    content = uploaded.read()
    try:
        phrases = parse_csv_blocklist(content)
    except UnicodeDecodeError:
        return jsonify({"error": "CSV file must use UTF-8 encoding"}), 400

    existing = load_user_blocklist().get("custom_patterns", [])
    merged, error = validate_custom_patterns(existing + phrases)
    if error:
        return jsonify({"error": error}), 400

    try:
        save_user_blocklist({"custom_patterns": merged})
    except OSError:
        app.logger.exception("Unable to save the imported custom blocklist")
        return jsonify({"error": "Unable to save the imported custom blocklist"}), 500
    return jsonify({"blocklist": merged, "saved": True})


@app.route("/audit-logs", methods=["GET", "DELETE"])
def audit_logs_endpoint():
    if request.method == "DELETE":
        try:
            with AUDIT_LOG_PATH.open("w", encoding="utf-8") as f:
                json.dump([], f)
        except OSError:
            app.logger.exception("Unable to clear the audit log")
            return jsonify({"error": "Unable to clear the audit log"}), 500
        return jsonify({"message": "Audit logs cleared successfully", "logs": []})

    try:
        logs = load_audit_logs()
    except (OSError, ValueError):
        app.logger.exception("Unable to read the audit log")
        return jsonify({"error": "Unable to read the audit log"}), 500
    return jsonify({"count": len(logs), "logs": logs})


@app.route("/stats", methods=["GET"])
def stats_endpoint():
    try:
        logs = load_audit_logs()
    except (OSError, ValueError):
        app.logger.exception("Unable to read audit statistics")
        return jsonify({"error": "Unable to read audit statistics"}), 500
    recent_risks = [l.get("risk_score", 0) for l in logs]
    avg_score = round(sum(recent_risks) / len(recent_risks), 1) if recent_risks else 0.0

    return jsonify({
        "metrics": METRICS,
        "recent_scans_logged": len(logs),
        "average_risk_score": avg_score,
        "rules_active": {
            "pii_and_secrets": len(COMPILED_SENSITIVE_RULES),
            "injection_categories": len(RULES.get("injection_categories", {})),
            "custom_blocklist_terms": len(load_user_blocklist().get("custom_patterns", []))
        }
    })


@app.route("/test-samples", methods=["GET"])
def test_samples():
    if BENCHMARK_PATH.exists():
        try:
            with BENCHMARK_PATH.open("r", encoding="utf-8") as f:
                samples = json.load(f)
                return jsonify({"samples": samples})
        except Exception:
            pass
    return jsonify({"samples": []})


@app.route("/benchmark", methods=["GET"])
def run_benchmark():
    if not BENCHMARK_PATH.exists():
        return jsonify({"error": "Benchmark dataset not found"}), 404

    try:
        with BENCHMARK_PATH.open("r", encoding="utf-8") as f:
            cases = json.load(f)
    except Exception as e:
        return jsonify({"error": f"Failed to load benchmark: {str(e)}"}), 500

    results = []
    correct_actions = 0
    start_time = time.time()
    user_blocklist = load_user_blocklist().get("custom_patterns", [])

    for case in cases:
        prompt = case["prompt"]
        expected_act = case.get("expected_action", "ALLOW")

        _, entities = mask_pii_and_secrets(prompt, user_blocklist)
        sensitive_matches = detect_sensitive_matches(prompt)
        inj_matches, inj_details = detect_prompt_injection(prompt, user_blocklist)
        risk_score, risk_level, action = build_risk_score(sensitive_matches, inj_details, entities)

        is_correct = (action == expected_act)
        if is_correct:
            correct_actions += 1

        results.append({
            "id": case.get("id"),
            "category": case.get("category"),
            "expected_action": expected_act,
            "actual_action": action,
            "risk_level": risk_level,
            "risk_score": risk_score,
            "passed": is_correct,
            "detected_injections": inj_matches,
            "detected_entities": [e["rule"] for e in entities]
        })

    total = len(cases)
    elapsed = round((time.time() - start_time) * 1000, 2)
    accuracy = round((correct_actions / total) * 100, 2) if total else 0.0

    return jsonify({
        "total_test_cases": total,
        "passed": correct_actions,
        "failed": total - correct_actions,
        "accuracy_percentage": accuracy,
        "benchmark_latency_ms": elapsed,
        "detailed_results": results
    })


@app.route("/scan", methods=["POST"])
def scan_prompt():
    t0 = time.time()
    data = request.get_json()
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400
    prompt = data.get("prompt", "")

    if not isinstance(prompt, str) or not prompt.strip():
        return jsonify({"error": "Prompt is required"}), 400
    if len(prompt) > MAX_PROMPT_CHARS:
        return jsonify({"error": f"Prompt cannot exceed {MAX_PROMPT_CHARS} characters"}), 413

    custom_patterns, error = validate_custom_patterns(data.get("custom_patterns", []))
    if error:
        return jsonify({"error": error}), 400
    user_blocklist = normalize_custom_patterns(
        load_user_blocklist().get("custom_patterns", [])
    )
    merged_custom_patterns = list(dict.fromkeys(user_blocklist + custom_patterns))

    # Step 1: Detect and sanitize PII, secrets, and custom blocklist words
    sanitized_prompt, detected_entities = mask_pii_and_secrets(prompt, merged_custom_patterns)
    sensitive_matches = detect_sensitive_matches(prompt)

    # Step 2: Detect prompt injections & jailbreaks
    injection_matches, injection_details = detect_prompt_injection(prompt, merged_custom_patterns)

    # Step 3: Compute risk score & recommendation
    risk_score, risk_level, action = build_risk_score(sensitive_matches, injection_details, detected_entities)

    latency_ms = round((time.time() - t0) * 1000, 2)

    # Hash only deterministic, non-sensitive scan metadata; this digest is not a signature.
    timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
    triggered_rule_ids = set(sensitive_matches)
    triggered_rule_ids.update(entity["rule"] for entity in detected_entities)
    triggered_rule_ids.update(detail["category_id"] for detail in injection_details)
    audit_metadata = {
        "timestamp": timestamp,
        "risk": risk_level,
        "risk_score": risk_score,
        "action": action,
        "triggered_rules": sorted(triggered_rule_ids),
        "sanitized_result_length": len(sanitized_prompt)
    }
    audit_hash = create_hash(audit_metadata)

    # Step 5: Update runtime metrics
    METRICS["total_scans"] += 1
    if action == "BLOCK":
        METRICS["blocked_count"] += 1
    elif action == "SANITIZE":
        METRICS["sanitized_count"] += 1
    else:
        METRICS["allowed_count"] += 1

    pii_entities = [e for e in detected_entities if e["category"] in ["pii", "government_id", "financial"]]
    secret_entities = [e for e in detected_entities if e["category"] == "secret"]

    METRICS["pii_redacted"] += len(pii_entities)
    METRICS["secrets_redacted"] += len(secret_entities)
    METRICS["injections_blocked"] += len(injection_matches)
    METRICS["threats_detected"] += len(detected_entities) + len(injection_matches)

    # Step 6: Save audit log entry
    scan_id = str(uuid.uuid4())[:8]
    audit_entry = {
        "scan_id": scan_id,
        "timestamp": timestamp,
        "risk": risk_level,
        "risk_score": risk_score,
        "action": action,
        "audit_hash": audit_hash,
        "triggered_rules": audit_metadata["triggered_rules"],
        "sanitized_result_length": audit_metadata["sanitized_result_length"],
        "threat_count": len(injection_matches) + len(detected_entities),
        "injection_categories": sorted({detail["category_id"] for detail in injection_details}),
        "latency_ms": latency_ms
    }
    try:
        save_audit_log_entry(audit_entry)
    except (OSError, ValueError):
        app.logger.exception("Unable to persist the scan audit record")
        return jsonify({"error": "Unable to persist the scan audit record"}), 500

    # Breakdown by category
    threat_breakdown = {
        "pii": len([e for e in detected_entities if e["category"] == "pii"]),
        "government_id": len([e for e in detected_entities if e["category"] == "government_id"]),
        "financial": len([e for e in detected_entities if e["category"] == "financial"]),
        "secrets": len(secret_entities),
        "injections": len(injection_matches),
        "custom_blocked": len([e for e in detected_entities if e["category"] == "custom_blocklist"])
    }

    return jsonify({
        "original_prompt_received": True,
        "sanitized_prompt": sanitized_prompt,
        "risk": risk_level,
        "action": action,
        "risk_score": risk_score,
        "detected_patterns": injection_matches,
        "injection_details": injection_details,
        "sensitive_matches": sensitive_matches,
        "entities_detected": detected_entities,
        "threat_breakdown": threat_breakdown,
        "audit_hash": audit_hash,
        "scan_id": scan_id,
        "latency_ms": latency_ms,
        "custom_patterns": merged_custom_patterns
    })


@app.route("/<path:filename>", methods=["GET"])
def serve_static(filename):
    file_path = EXTENSION_DIR / filename
    if file_path.is_file():
        return send_from_directory(EXTENSION_DIR, filename)
    return jsonify({"error": f"Resource '{filename}' not found"}), 404


if __name__ == "__main__":
    setup_pid_and_token()
    host = os.environ.get("SHIELDSTACK_HOST", "127.0.0.1")
    port = int(os.environ.get("SHIELDSTACK_PORT", 5000))
    debug = os.environ.get("SHIELDSTACK_DEBUG", "0").lower() in ("1", "true", "yes")
    app.run(host=host, port=port, debug=debug)
