import logging
import re
import threading
from urllib.parse import quote
from flask import Flask, render_template, request, redirect, url_for, jsonify
from .. import config, db, diag, licence, sync
from ..log_redact import sanitize_logs

logger = logging.getLogger(__name__)

app = Flask(__name__, template_folder="templates", static_folder="static")
def _get_secret_key():
    stored = db.get_setting("flask_secret_key")
    if stored:
        return stored
    import secrets as _secrets
    key = _secrets.token_hex(32)
    db.set_setting("flask_secret_key", key)
    return key

app.secret_key = _get_secret_key()

import os
APP_VERSION = os.environ.get("APP_VERSION", "dev")

def _nav_health():
    """'ok' or 'bad' for the dot next to Status in the sidebar, '' before any sync."""
    try:
        if _last_run_failure_messages():
            return "bad"
        return "ok" if db.get_last_sync() else ""
    except Exception:
        return ""

@app.context_processor
def inject_globals():
    return {
        "app_version": APP_VERSION,
        "sidebar_enabled": db.get_setting("enable_sidebar") != "0",
        "nav_health": _nav_health(),
    }

def _detect_container_name():
    """Detect container name from mounted compose file or fall back to default."""
    import os, re, subprocess
    candidates = []
    compose_path = "/compose/docker-compose.yml"
    if os.path.exists(compose_path):
        try:
            with open(compose_path) as f:
                for line in f:
                    if "container_name:" in line:
                        candidates.append(line.split("container_name:")[-1].strip().strip('"').strip("'"))
                        break
        except Exception:
            pass
    try:
        with open("/etc/hostname") as f:
            hostname = f.read().strip()
            if re.fullmatch(r"[0-9a-f]{12,64}", hostname):
                candidates.append(hostname)
    except Exception:
        pass
    try:
        with open("/proc/self/cgroup") as f:
            for line in f:
                match = re.search(r"([0-9a-f]{64})", line)
                if match:
                    candidates.append(match.group(1))
    except Exception:
        pass
    candidates.append("bridge-bank")

    seen = set()
    for candidate in candidates:
        if not candidate or candidate in seen:
            continue
        seen.add(candidate)
        try:
            result = subprocess.run(
                ["docker", "inspect", "--format", "{{.Id}}", candidate],
                capture_output=True, text=True, timeout=3,
            )
            if result.returncode == 0 and result.stdout.strip():
                return candidate
        except Exception:
            pass
    return candidates[0]

CONTAINER_NAME = _detect_container_name()
IMAGE_NAME = "daalves/bridge-bank:latest"

def _docker_arch():
    import platform
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        return "amd64", ""
    if machine in ("aarch64", "arm64"):
        return "arm64", ""
    if machine.startswith("armv7"):
        return "arm", "v7"
    if machine.startswith("armv6"):
        return "arm", "v6"
    return machine, ""

def _remote_image_digests(repo, tag, token):
    import requests as _req
    accept = (
        "application/vnd.oci.image.index.v1+json, "
        "application/vnd.docker.distribution.manifest.list.v2+json, "
        "application/vnd.oci.image.manifest.v1+json, "
        "application/vnd.docker.distribution.manifest.v2+json"
    )
    resp = _req.get(
        f"https://registry-1.docker.io/v2/{repo}/manifests/{tag}",
        headers={"Authorization": f"Bearer {token}", "Accept": accept},
        timeout=5,
    )
    resp.raise_for_status()
    digests = {resp.headers.get("Docker-Content-Digest", "")}
    content_type = resp.headers.get("Content-Type", "")
    if "manifest.list" in content_type or "image.index" in content_type:
        arch, variant = _docker_arch()
        for manifest in resp.json().get("manifests", []):
            platform_info = manifest.get("platform") or {}
            if platform_info.get("architecture") != arch:
                continue
            if variant and platform_info.get("variant") != variant:
                continue
            digests.add(manifest.get("digest", ""))
    return {digest for digest in digests if digest}

def _local_image_digests(image_name):
    import json, subprocess
    result = subprocess.run(
        ["docker", "inspect", "--format", "{{json .RepoDigests}}", image_name],
        capture_output=True, text=True, timeout=10,
    )
    if result.returncode != 0:
        return set()
    try:
        repo_digests = json.loads(result.stdout.strip() or "[]")
    except Exception:
        return set()
    return {
        digest.split("@")[-1]
        for digest in repo_digests
        if "@" in digest
    }

def _get_bank_account_limit() -> int:
    try:
        info = licence.get_activation_info()
        return max(1, int(info.get("bank_account_limit", 2) or 2))
    except Exception:
        return 2

def _config_bool(name, default=True):
    raw = getattr(config, name, None)
    if raw in (None, ""):
        return default
    return str(raw).strip().lower() in ("1", "true", "yes", "on")

def _sync_bank_seats(accounts):
    if not config.LICENCE_KEY:
        db.set_setting("license_bank_limit_error", "")
        return {"ok": True, "used": 0, "limit": _get_bank_account_limit()}
    result = licence.sync_bank_seats(accounts)
    if result.get("ok"):
        db.set_setting("license_bank_limit_error", "")
    elif not result.get("network"):
        db.set_setting("license_bank_limit_error", result.get("error", ""))
    return result

def _get_bank_seat_error(accounts=None):
    accounts = accounts if accounts is not None else db.get_all_bank_accounts()
    result = _sync_bank_seats(accounts)
    if result.get("ok") or result.get("network"):
        return None, result
    return result.get("error"), result

def _ensure_global_bank_capacity(current_accounts, new_seats=1):
    result = _sync_bank_seats(current_accounts)
    if not result.get("ok"):
        if result.get("network"):
            return "Could not confirm your global bank slot availability right now. Please try again in a moment."
        return result.get("error") or "Bank account limit reached for this license."
    used = int(result.get("used") or 0)
    limit = int(result.get("limit") or _get_bank_account_limit())
    if used + new_seats > limit:
        return f"Bank account limit reached ({limit}). Disconnect a bank on another machine or add another bank slot before connecting a new one."
    return None

def _claim_bank_seat(account):
    result = licence.claim_bank_seat(account)
    if result.get("ok"):
        db.set_setting("license_bank_limit_error", "")
        return None
    if result.get("network"):
        return "Could not confirm your global bank slot availability right now. Please try again in a moment."
    return result.get("error") or "Bank account limit reached for this license."

def _split_session_banks(accounts):
    """Banks where an account on an older session could move onto the newest one.

    At a bank that allows only one active consent this is a broken state
    rather than a choice: creating the second authorisation revoked the first,
    so every row on an older session now fails while the newest one keeps
    working. Enable Banking reports all of those sessions as AUTHORIZED, so
    comparing the stored rows is the only way to see it.

    A second session alone does not prove that, though. Revolut keeps a
    personal and a business profile on separate authorisations that both keep
    working, and flagging those never clears: renewing either one only flips
    which of them looks older. So a row is named only when the newest session
    provably covers its account, or, for sessions recorded before Bridge Bank
    kept track of their accounts, when the bank is already refusing the row's
    own authorisation (the auth_refused flag from _mark_sync_failures).
    """
    session_accounts = db.get_session_accounts()
    held = {a.get("account_uid") for a in accounts if a.get("account_uid")}
    groups = {}
    for a in accounts:
        if a.get("sync_mode") == "balance" or not a.get("session_id"):
            continue
        key = (a.get("bank_name") or "", a.get("bank_country") or "")
        groups.setdefault(key, []).append(a)
    split = []
    for (bank_name, bank_country), rows in sorted(groups.items()):
        if len({r.get("session_id") for r in rows}) < 2:
            continue
        newest = max(rows, key=sync.session_rank)
        newest_accounts = session_accounts.get(newest.get("session_id"))
        named = []
        for r in rows:
            if r.get("session_id") == newest.get("session_id"):
                continue
            targets, matched = sync.rebind_targets(r, newest_accounts, session_accounts, held)
            if matched or (r.get("auth_refused") and (targets is None or targets)):
                named.append((r, matched))
        if not named:
            continue
        split.append({
            "bank_name": bank_name,
            "bank_country": bank_country,
            "newest_account": newest.get("actual_account"),
            "stale_names": [r.get("actual_account") for r, _matched in named],
            # The page only says the older connection stopped working, or that
            # the newest one covers these accounts, when that is known.
            "stopped": any(r.get("auth_refused") for r, _matched in named),
            "covered": all(matched for _r, matched in named),
        })
    return split

def _mark_sync_failures(accounts):
    """Flag each account with how it fared on the last sync cycle.

    Cards show "Needs re-authorisation" instead of a blanket "Connected", and
    an authorisation the bank refused is the evidence that an account left on
    an older session has actually stopped working.
    """
    failure_messages = _last_run_failure_messages()
    for a in accounts:
        label = sync.bank_label(a)
        matched = next((m for m in failure_messages if m.startswith(label + ":") or m == label), None)
        a["sync_failed"] = bool(matched)
        a["needs_reauth"] = bool(matched) and ("re-authorize" in matched.lower() or "re-authorise" in matched.lower())
        a["auth_refused"] = bool(matched) and sync.is_auth_refusal(matched)
    return accounts

def _remember_session_accounts(session_id, accounts):
    """Record which accounts a session covers, so the Bank page can tell a
    split connection from separate ones without asking Enable Banking on every
    render. Bookkeeping only: a failure here must never fail the flow."""
    try:
        db.record_session_accounts(session_id, [
            {"uid": _account_uid_of(a), "identification_hash": a.get("identification_hash") or ""}
            for a in accounts if isinstance(a, dict) and _account_uid_of(a)])
    except Exception as e:
        logger.warning("Could not record the accounts of session %s: %s", session_id, e)
    try:
        sync.remember_account_ibans(accounts)
    except Exception as e:
        logger.warning("Could not record the IBANs of session %s: %s", session_id, e)

_iban_lookup_lock = threading.Lock()
IBAN_LOOKUP_MAX_DAYS = 3

def _look_up_missing_ibans():
    """Fetch the own IBAN of accounts connected before Bridge Bank kept it.

    Runs while the customer has a page open, with their IP and browser sent
    along, so the bank counts it as the account holder being present and not
    as one of the four daily background requests the syncs rely on. Each
    account is tried at most once a day and on three days in all (a bank
    that never answers is not asked forever), and a failure changes nothing.
    """
    import datetime, json
    missing = [a for a in db.get_all_bank_accounts()
               if a.get("sync_mode") != "balance"
               and (a.get("provider") or "enablebanking") == "enablebanking"
               and a.get("account_uid") and not a.get("iban")]
    if not missing:
        return
    today = datetime.date.today().isoformat()
    try:
        tried = json.loads(db.get_setting("iban_lookup_tried") or "{}")
    except ValueError:
        tried = {}

    def due(a):
        last, count = (tried.get(str(a["id"])) or ["", 0])[:2]
        return last != today and count < IBAN_LOOKUP_MAX_DAYS

    todo = [a for a in missing if due(a)]
    if not todo or not _iban_lookup_lock.acquire(blocking=False):
        return
    try:
        forwarded = (request.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
        psu_ip = forwarded or request.remote_addr or ""
        psu_user_agent = request.headers.get("User-Agent") or ""
        for a in todo:
            count = (tried.get(str(a["id"])) or ["", 0])[1]
            tried[str(a["id"])] = [today, count + 1]
        db.set_setting("iban_lookup_tried", json.dumps(tried))
    except Exception:
        _iban_lookup_lock.release()
        raise

    def look_up():
        from .. import enablebanking
        try:
            for a in todo:
                try:
                    iban = enablebanking.fetch_account_iban(a["account_uid"], psu_ip, psu_user_agent)
                except Exception as e:
                    logger.info("Could not read the IBAN of %s yet: %s", sync.bank_label(a), e)
                    continue
                if iban:
                    db.update_bank_account_field(a["id"], "iban", iban)
                    logger.info("Stored the account's own IBAN for %s", sync.bank_label(a))
        finally:
            _iban_lookup_lock.release()

    threading.Thread(target=look_up, daemon=True).start()

def _start_iban_lookup():
    try:
        _look_up_missing_ibans()
    except Exception as e:
        logger.warning("Could not start the IBAN lookup: %s", e)

def _rebind_candidates(bank_name, bank_country, newest_session_id, newest_accounts, look_up_older=False):
    """Every account at one bank left on an older session, with what the newest could take.

    Returns (row, targets, matched) triples, as sync.rebind_targets describes
    them. With look_up_older, older sessions whose accounts were never recorded
    are read once so their identification_hash can be matched; only sessions
    created before Bridge Bank recorded them need it.
    """
    all_accounts = _mark_sync_failures(db.get_all_bank_accounts())
    held = {a.get("account_uid") for a in all_accounts if a.get("account_uid")}
    stale = [a for a in all_accounts
             if a.get("sync_mode") != "balance"
             and a.get("bank_name") == bank_name
             and a.get("bank_country") == bank_country
             and a.get("session_id")
             and a.get("session_id") != newest_session_id]
    session_accounts = db.get_session_accounts()
    free = [a for a in newest_accounts if _account_uid_of(a) and _account_uid_of(a) not in held]
    unrecorded = sorted({r["session_id"] for r in stale} - set(session_accounts))
    if look_up_older and free and unrecorded:
        from .. import enablebanking
        for sid in unrecorded:
            try:
                _remember_session_accounts(sid, enablebanking.get_session(sid).get("accounts") or [])
            except Exception as e:
                logger.warning("Could not read older session %s to match its accounts: %s", sid, e)
        session_accounts = db.get_session_accounts()
    return [(row,) + sync.rebind_targets(row, newest_accounts, session_accounts, held)
            for row in stale]

def _rebind_offered(row, targets, matched):
    """Whether the re-bind offers this row a move at all.

    Only when the newest session provably covers its account, or when that
    cannot be told but the bank is already refusing the row's own
    authorisation. Anything else stays where it is: banks also keep accounts
    on separate connections by design, and moving one of those onto another
    account would import that account's transactions into it.
    """
    return matched or (row.get("auth_refused") and bool(targets))

def _connected_banks(accounts):
    """Banks that already hold an authorisation, newest-first per bank.

    The connect form warns on these: authorising a bank a second time creates
    a second consent, and the banks that allow only one revoke the first.
    """
    seen = []
    for a in accounts:
        if a.get("sync_mode") == "balance" or not a.get("session_id"):
            continue
        entry = {"name": a.get("bank_name") or "", "country": a.get("bank_country") or ""}
        if entry not in seen:
            seen.append(entry)
    return seen

def _actual_accounts():
    """Accounts in Actual Budget as {id, name, closed}; empty when it cannot be reached."""
    try:
        from actual import Actual
        from actual.queries import get_accounts
        from ..sync import ensure_actual_compat_patches
        ensure_actual_compat_patches()
        with Actual(base_url=config.ACTUAL_URL, password=config.ACTUAL_PASSWORD,
                    encryption_password=config.ACTUAL_ENCRYPTION_PASSWORD or None,
                    file=config.ACTUAL_SYNC_ID, data_dir="/data/actual-cache") as actual:
            return [{"id": a.id, "name": a.name, "closed": bool(a.closed)}
                    for a in get_accounts(actual.session)]
    except Exception as e:
        logger.error("Failed to list Actual accounts: %s", e)
        return []

def _actual_account_names():
    """Account names from Actual Budget; empty when it cannot be reached."""
    return [a["name"] for a in _actual_accounts()]

COUNTRIES = [
    ("AT","Austria"),("BE","Belgium"),("HR","Croatia"),("CY","Cyprus"),
    ("CZ","Czech Republic"),("DK","Denmark"),("EE","Estonia"),("FI","Finland"),
    ("FR","France"),("DE","Germany"),("GR","Greece"),("HU","Hungary"),
    ("IE","Ireland"),("IT","Italy"),("LV","Latvia"),("LT","Lithuania"),
    ("LU","Luxembourg"),("MT","Malta"),("NL","Netherlands"),("NO","Norway"),
    ("PL","Poland"),("PT","Portugal"),("RO","Romania"),("SK","Slovakia"),
    ("SI","Slovenia"),("ES","Spain"),("SE","Sweden"),("GB","United Kingdom"),
]

# ---------------------------------------------------------------------------
# Root
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    if not config.is_configured():
        return redirect(url_for("setup_license"))
    if not config.is_connected():
        return redirect(url_for("bank"))
    return redirect(url_for("status"))

# ---------------------------------------------------------------------------
# Setup step 1: License
# ---------------------------------------------------------------------------

@app.route("/setup", methods=["GET", "POST"])
def setup_license():
    error = None
    limit_reached = False
    if request.method == "POST":
        key = request.form.get("license_key", "").strip()
        replace_others = request.form.get("replace_others") == "1"
        result = licence.activate(key, replace_others=replace_others)
        if not result["valid"] and not result.get("offline"):
            error = result["error"] or "Invalid license key."
            limit_reached = bool(result.get("limit_reached"))
        else:
            config.set("LICENCE_KEY", key)
            return redirect(url_for("setup_actual"))
    return render_template("setup_license.html",
        error=error,
        limit_reached=limit_reached,
        license_key=(request.form.get("license_key", "").strip() if limit_reached else config.LICENCE_KEY),
        active="license",
    )

# ---------------------------------------------------------------------------
# Setup step 2: Enable Banking
# ---------------------------------------------------------------------------

@app.route("/setup/bank", methods=["GET", "POST"])
def setup_bank():
    error = None
    if request.method == "POST":
        app_id      = request.form.get("eb_app_id", "").strip()
        psu_type    = request.form.get("eb_psu_type", "personal").strip()
        pem_file    = request.files.get("pem_file")
        pem_content = ""
        if pem_file and pem_file.filename:
            pem_content = pem_file.read().decode("utf-8", errors="ignore").strip()
            if "PRIVATE KEY" not in pem_content:
                error = "This doesn't look like a valid .pem file. Make sure you upload the private key file from Enable Banking."
        existing_pem = db.get_setting("eb_pem_content")
        if error:
            pass  # keep the stored key and settings as they were
        elif not app_id:
            error = "Application ID is required."
        elif not pem_content and not existing_pem:
            error = "Please upload your private.pem file."
        else:
            config.set("EB_APPLICATION_ID", app_id)
            config.set("EB_PSU_TYPE", psu_type)
            db.set_setting("eb_app_id", app_id)
            if pem_content:
                db.set_setting("eb_pem_content", pem_content)
            return redirect(url_for("setup_actual"))
    return render_template("setup_bank.html",
        error=error,
        eb_app_id=config.EB_APPLICATION_ID or db.get_setting("eb_app_id"),
        eb_psu_type=config.EB_PSU_TYPE,
        pem_uploaded=bool(db.get_setting("eb_pem_content")),
        active="bank",
    )

# ---------------------------------------------------------------------------
# Setup step 3: Actual Budget
# ---------------------------------------------------------------------------

@app.route("/setup/actual", methods=["GET", "POST"])
def setup_actual():
    error = None
    if request.method == "POST":
        url         = request.form.get("actual_url", "").strip().rstrip("/")
        password    = request.form.get("actual_password", "").strip()
        enc_password = request.form.get("actual_encryption_password", "").strip() or None
        sync_id     = request.form.get("actual_sync_id", "").strip()
        account     = request.form.get("actual_account", "").strip()
        if not url or not password or not sync_id or not account:
            error = "All fields are required."
        else:
            # Validate connection before saving
            try:
                from actual import Actual
                from ..sync import ensure_actual_compat_patches
                ensure_actual_compat_patches()
                with Actual(base_url=url, password=password, encryption_password=enc_password, file=sync_id, data_dir="/data/actual-cache"):
                    pass
            except ConnectionError:
                error = f"Could not reach Actual Budget at {url}. Make sure the URL is correct and Actual Budget is running."
            except Exception as e:
                err_str = str(e).lower()
                if "password" in err_str or "auth" in err_str or "401" in err_str:
                    error = "Wrong password. Check your Actual Budget password and try again."
                elif "file" in err_str or "sync" in err_str or "not found" in err_str:
                    error = "Sync ID not found. Open Actual Budget → Settings → Show advanced settings → Sync ID."
                else:
                    error = f"Could not connect to Actual Budget: {e}"
            if not error:
                config.set("ACTUAL_URL", url)
                config.set("ACTUAL_PASSWORD", password)
                config.set("ACTUAL_ENCRYPTION_PASSWORD", enc_password or "")
                config.set("ACTUAL_SYNC_ID", sync_id)
                config.set("ACTUAL_ACCOUNT", account)
                return redirect(url_for("setup_notifications"))
    return render_template("setup_actual.html",
        error=error,
        actual_url=config.ACTUAL_URL,
        actual_password=config.ACTUAL_PASSWORD,
        actual_encryption_password=config.ACTUAL_ENCRYPTION_PASSWORD,
        actual_sync_id=config.ACTUAL_SYNC_ID,
        actual_account=config.ACTUAL_ACCOUNT,
        active="actual",
    )

# ---------------------------------------------------------------------------
# Setup step 4: Notifications
# ---------------------------------------------------------------------------

@app.route("/setup/notifications", methods=["GET", "POST"])
def setup_notifications():
    error = None
    if request.method == "POST":
        notify_email  = request.form.get("notify_email", "").strip()
        smtp_user     = request.form.get("smtp_user", "").strip()
        smtp_password = request.form.get("smtp_password", "").strip()
        smtp_from     = request.form.get("smtp_from", "").strip()
        smtp_host     = request.form.get("smtp_host", "").strip()
        smtp_port     = request.form.get("smtp_port", "587").strip() or "587"
        smtp_security = request.form.get("smtp_security", "starttls").strip() or "starttls"
        smtp_tls_verify = "true" if request.form.get("smtp_tls_verify") == "on" else "false"
        if smtp_security == "none":
            # The page greys the box out (so the browser doesn't send it) when
            # there's no TLS. Keep checks on for when TLS is picked again.
            smtp_tls_verify = "true"
        smtp_auth     = request.form.get("smtp_auth", "true").strip() or "true"
        notify_on     = request.form.get("notify_on", "all").strip()
        holder_name   = request.form.get("holder_name", "").strip()
        sender = smtp_from or smtp_user
        if notify_on != "never" and not notify_email:
            error = "Notification email is required."
        elif notify_on != "never" and smtp_auth != "false" and (not smtp_user or not smtp_password):
            error = "SMTP username and password are required when authentication is enabled."
        elif notify_on != "never" and not sender:
            error = "A sender address is required."
        elif notify_on != "never" and not smtp_host and not smtp_user:
            error = "SMTP host is required when no sending account is configured."
        else:
            config.set("NOTIFY_EMAIL", notify_email)
            config.set("SMTP_USER", smtp_user)
            config.set("SMTP_PASSWORD", smtp_password)
            config.set("SMTP_FROM", smtp_from)
            config.set("SMTP_HOST", smtp_host)
            config.set("SMTP_PORT", smtp_port)
            config.set("SMTP_SECURITY", smtp_security)
            config.set("SMTP_TLS_VERIFY", smtp_tls_verify)
            config.set("SMTP_AUTH", smtp_auth)
            config.set("NOTIFY_ON", notify_on)
            config.set("ACCOUNT_HOLDER_NAME", holder_name)
            scheme = request.headers.get("X-Forwarded-Proto", request.scheme)
            host   = request.headers.get("X-Forwarded-Host", request.host)
            config.set("BRIDGE_BANK_URL", f"{scheme}://{host}")
            return redirect(url_for("bank"))
    return render_template("setup_notifications.html",
        error=error,
        notify_email=config.NOTIFY_EMAIL,
        smtp_user=config.SMTP_USER,
        smtp_password=config.SMTP_PASSWORD,
        smtp_from=config.SMTP_FROM,
        smtp_host=config.SMTP_HOST,
        smtp_port=config.SMTP_PORT,
        smtp_security=config.SMTP_SECURITY,
        smtp_tls_verify=config.SMTP_TLS_VERIFY,
        smtp_auth=config.SMTP_AUTH,
        notify_on=config.NOTIFY_ON,
        holder_name=config.ACCOUNT_HOLDER_NAME,
        active="notifications",
    )

@app.route("/email/test", methods=["POST"])
def test_email():
    from .. import email_notify
    # Save current form values so the test uses what the user sees
    data = request.get_json(silent=True) or {}
    new_user = (data.get("smtp_user") or "").strip() or config.SMTP_USER
    new_host = (data.get("smtp_host") or "").strip() if "smtp_host" in data else config.SMTP_HOST
    new_auth = (data.get("smtp_auth") or "true").strip() if "smtp_auth" in data else config.SMTP_AUTH
    new_server = email_notify._smtp_host_for(new_user, new_host) if new_user else new_host
    if (not data.get("smtp_password") and config.SMTP_PASSWORD
            and email_notify._as_bool(new_auth, True)
            and (new_server or "").lower() != (email_notify._smtp_host() or "").lower()):
        # The saved password only ever goes to the server it was saved for.
        return jsonify({"error": "Enter the SMTP password again to send through a different server."}), 400
    if data.get("notify_email"):
        config.set("NOTIFY_EMAIL", data["notify_email"].strip())
    if data.get("smtp_user"):
        config.set("SMTP_USER", data["smtp_user"].strip())
    if data.get("smtp_password"):
        config.set("SMTP_PASSWORD", data["smtp_password"].strip())
    if "smtp_from" in data:
        config.set("SMTP_FROM", (data.get("smtp_from") or "").strip())
    if "smtp_host" in data:
        config.set("SMTP_HOST", (data.get("smtp_host") or "").strip())
    if "smtp_port" in data:
        config.set("SMTP_PORT", (data.get("smtp_port") or "587").strip())
    if "smtp_security" in data:
        config.set("SMTP_SECURITY", (data.get("smtp_security") or "starttls").strip())
    if "smtp_tls_verify" in data:
        # No TLS means nothing to verify: keep checks on for when TLS is picked again.
        verify = "true" if (config.SMTP_SECURITY or "").strip() == "none" else (data.get("smtp_tls_verify") or "true").strip()
        config.set("SMTP_TLS_VERIFY", verify)
    if "smtp_auth" in data:
        config.set("SMTP_AUTH", (data.get("smtp_auth") or "true").strip())
    try:
        email_notify.send_test(data.get("notify_on"))
        return jsonify({"ok": True})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/email/unsubscribe-status")
def unsubscribe_status():
    email = config.NOTIFY_EMAIL
    if not email:
        return jsonify({"unsubscribed": False})
    try:
        import requests as _requests
        resp = _requests.post("https://api.bridgebank.app/is-unsubscribed", json={"email": email}, timeout=5)
        return jsonify({"unsubscribed": resp.ok and resp.json().get("unsubscribed", False)})
    except Exception:
        return jsonify({"unsubscribed": False})

@app.route("/email/unsubscribe", methods=["POST"])
def unsubscribe_email():
    email = config.NOTIFY_EMAIL
    if not email:
        return jsonify({"error": "No notification email configured"}), 400
    try:
        import requests as _requests
        resp = _requests.get(f"https://api.bridgebank.app/unsubscribe?email={email}", timeout=5)
        if resp.ok:
            return jsonify({"ok": True})
        return jsonify({"error": "Failed to unsubscribe"}), 500
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/email/resubscribe", methods=["POST"])
def resubscribe_email():
    email = config.NOTIFY_EMAIL
    if not email:
        return jsonify({"error": "No notification email configured"}), 400
    try:
        import requests as _requests
        resp = _requests.post("https://api.bridgebank.app/resubscribe", json={"email": email}, timeout=5)
        if resp.ok:
            from .. import email_notify
            email_notify._unsubscribed_cache.pop(email, None)
            return jsonify({"ok": True})
        return jsonify({"error": "Failed to resubscribe"}), 500
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/setup/sync", methods=["GET", "POST"])
def setup_sync():
    error = None
    if request.method == "POST":
        raw_time = request.form.get("sync_time", "06:00").strip()
        sync_frequency = config.parse_sync_frequency(request.form.get("sync_frequency", "24"))
        sync_time = config.parse_sync_time(raw_time)
        start_date = request.form.get("start_sync_date", "").strip()
        # A bad value would stop the scheduler, so nothing is saved until both read.
        # Manual only doesn't use the time: a blank or bad one keeps the saved time.
        if sync_frequency is None:
            error = "Choose how often to sync."
        elif sync_time is None and sync_frequency != 0:
            error = "Enter the sync time as HH:MM, for example 06:00."
    if request.method == "POST" and not error:
        auto_link_transfer_values = [
            value.strip().lower()
            for value in request.form.getlist("auto_link_transfers")
        ]
        if sync_time:
            config.set("SYNC_TIME", sync_time)
        config.set("SYNC_FREQUENCY", str(sync_frequency))
        auto_link_transfers = any(
            value in ("1", "true", "yes", "on")
            for value in auto_link_transfer_values
        )
        config.set("AUTO_LINK_TRANSFERS", "true" if auto_link_transfers else "false")
        # A form without the field (an older page still open) leaves it as is.
        iban_in_notes_values = [v.strip().lower() for v in request.form.getlist("iban_in_notes")]
        if iban_in_notes_values:
            iban_in_notes = any(v in ("1", "true", "yes", "on") for v in iban_in_notes_values)
            config.set("IBAN_IN_NOTES", "true" if iban_in_notes else "false")
        if start_date:
            config.set("START_SYNC_DATE", start_date)
        _start_scheduler_if_ready()
        return redirect(url_for("status"))
    has_synced = bool(db.get_last_sync())
    return render_template("setup_sync.html",
        error=error,
        sync_time=config.sync_time(),
        sync_frequency=str(config.sync_frequency()),
        auto_link_transfers=_config_bool("AUTO_LINK_TRANSFERS", True),
        iban_in_notes=_config_bool("IBAN_IN_NOTES", False),
        start_sync_date=config.START_SYNC_DATE or __import__('datetime').date.today().isoformat(),
        is_configured=config.is_configured(),
        has_synced=has_synced,
        active="sync",
    )

# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------

@app.route("/health")
def health():
    from datetime import datetime, timezone
    import schedule as _sched

    status = "ok"
    checks = {}

    # Last sync check
    recent = db.get_recent_syncs(limit=1)
    if recent:
        last = recent[0]
        checks["last_sync"] = {
            "ran_at": last["ran_at"],
            "status": last["status"],
            "message": last.get("message", ""),
        }
        if last["status"] != "success":
            status = "degraded"
        # Check if sync is overdue (more than frequency + 2h buffer)
        try:
            freq = config.sync_frequency()
            if freq > 0:
                last_dt = datetime.fromisoformat(last["ran_at"]).replace(tzinfo=timezone.utc)
                hours_since = (datetime.now(timezone.utc) - last_dt).total_seconds() / 3600
                checks["hours_since_last_sync"] = round(hours_since, 1)
                if hours_since > freq + 2:
                    status = "degraded"
                    checks["sync_overdue"] = True
        except Exception:
            pass
    else:
        checks["last_sync"] = None

    # Bank session expiry check (skip balance-only providers)
    accounts = db.get_all_bank_accounts()
    expiring = []
    for acc in accounts:
        if acc.get("sync_mode") == "balance":
            continue
        if acc.get("session_expiry"):
            try:
                exp_dt = datetime.fromisoformat(acc["session_expiry"]).replace(tzinfo=timezone.utc)
                days_left = (exp_dt - datetime.now(timezone.utc)).days
                if days_left < 7:
                    expiring.append({"bank": acc["bank_name"], "days_left": days_left})
                    if days_left <= 0:
                        status = "unhealthy"
            except Exception:
                pass
    checks["banks_connected"] = len(accounts)
    if expiring:
        checks["sessions_expiring_soon"] = expiring

    # Scheduler check — revive the loop thread if it somehow died
    from .. import scheduler as _scheduler
    freq = config.sync_frequency()
    if freq > 0 and config.is_configured() and not _scheduler.is_alive():
        logger.warning("Scheduler thread not running; restarting it")
        _start_scheduler_if_ready()
        status = "degraded" if status == "ok" else status
        checks["scheduler_restarted"] = True
    checks["scheduler_alive"] = _scheduler.is_alive()
    checks["scheduler_jobs"] = len(_sched.get_jobs())

    code = 200 if status == "ok" else (200 if status == "degraded" else 503)
    return jsonify({"status": status, **checks}), code

@app.route("/api/version")
def api_version():
    return jsonify({"version": APP_VERSION})

# ---------------------------------------------------------------------------
# API endpoints
# ---------------------------------------------------------------------------

@app.route("/api/timezone", methods=["POST"])
def api_timezone():
    from zoneinfo import available_timezones
    data = request.get_json(silent=True) or {}
    tz = data.get("tz", "")
    if not tz or tz not in available_timezones():
        return jsonify({"ok": False}), 400
    if tz != config.TIMEZONE:
        config.set("TIMEZONE", tz)
        from .. import scheduler
        scheduler.start()
    return jsonify({"ok": True})

@app.route("/api/bank-status")
def bank_status():
    return jsonify({"connected": db.get_bank_account_count() > 0})

@app.route("/api/auth-progress")
def api_auth_progress():
    """Live state of the current bank auth attempt, polled by the bank page
    so the tab left behind flips when the relay (or the browser) finishes."""
    return jsonify({
        "status":  db.get_setting("auth_flow_status"),
        "outcome": db.get_setting("auth_flow_outcome"),
        "message": db.get_setting("auth_flow_message"),
        "note":    db.get_setting("auth_relay_note"),
        "picker_pending": bool(db.get_setting("pending_auth_accounts")),
    })

@app.route("/api/detect-url")
def detect_url():
    scheme = request.headers.get("X-Forwarded-Proto", request.scheme)
    host   = request.headers.get("X-Forwarded-Host", request.host)
    return jsonify({"url": f"{scheme}://{host}"})

@app.route("/api/last-sync")
def last_sync_api():
    return jsonify({"ran_at": db.get_last_sync() or ""})

@app.route("/api/providers")
def providers_api():
    """List available balance-only providers and their credential fields."""
    from ..providers import get_all_providers
    return jsonify(get_all_providers())

@app.route("/api/actual-accounts")
def actual_accounts_api():
    """List account names from Actual Budget for validation/autocomplete.

    With ?detail=1, the open accounts as {id, name, synced_by}, for choosing
    which one a bank syncs into; synced_by names the bank account already
    syncing into it, if any.
    """
    if request.args.get("detail") != "1":
        return jsonify(_actual_account_names())
    holders = {a.get("actual_account_id"): a for a in db.get_all_bank_accounts()
               if a.get("actual_account_id") and a.get("sync_mode") != "payouts"}
    return jsonify([
        {"id": a["id"], "name": a["name"],
         "synced_by": holders[a["id"]]["id"] if a["id"] in holders else None,
         "synced_as": holders[a["id"]].get("sync_mode") if a["id"] in holders else None}
        for a in _actual_accounts() if not a["closed"]
    ])

def _remove_payout_rows(account):
    """Best effort: Stripe rows nobody's bank took over leave with the connection."""
    try:
        removed = sync.remove_payout_rows(account)
        if removed:
            logger.info("Removed %d Stripe payout rows no bank took over", removed)
    except Exception as e:
        logger.warning("Could not remove Stripe payout rows: %s", e)

def _connect_payouts(form):
    """Connect Stripe payouts to an Actual account a bank already syncs into.

    Returns an error message for the page, or None once it is saved.
    """
    from ..providers import get_provider
    from ..providers.stripe_payouts import StripeKeyError
    from .. import crypto
    key = (form.get("cred_api_key") or "").strip()
    target_id = (form.get("actual_account_id") or "").strip()
    if not key:
        return "Paste your Stripe restricted key."
    if not target_id:
        return "Choose the Actual Budget account your payouts land in."
    current_accounts = db.get_all_bank_accounts()
    if any(a.get("sync_mode") == "payouts" and a.get("actual_account_id") == target_id
           for a in current_accounts):
        return "Stripe payouts already go into that account."
    error = _ensure_global_bank_capacity(current_accounts, new_seats=1)
    if error:
        return error
    available = _actual_accounts()
    if not available:
        return "Could not reach Actual Budget to check the account. Please try again."
    target = next((a for a in available if a["id"] == target_id and not a["closed"]), None)
    if not target:
        return "That account is not an open account in Actual Budget. Please choose another."
    provider = get_provider("stripe")
    try:
        provider.validate_credentials({"api_key": key})
    except StripeKeyError as e:
        return str(e)
    except Exception as e:
        logger.warning("Could not check the Stripe key: %s", e)
        return "Could not reach Stripe to check the key. Please try again."
    account_id = db.add_bank_account(
        session_id="", account_uid="", bank_name=provider.display_name, bank_country="",
        actual_account=target["name"], provider="stripe",
        provider_credentials=crypto.encrypt_credentials({"api_key": key}),
        sync_mode="payouts",
    )
    db.update_bank_account_field(account_id, "actual_account_id", target_id)
    seat_error = _claim_bank_seat(db.get_bank_account(account_id))
    if seat_error:
        db.remove_bank_account(account_id)
        return seat_error
    logger.info('Stripe payouts now go into "%s"', target["name"])
    return None

@app.route("/bank/actual-account", methods=["POST"])
def change_actual_account():
    """Point one bank account at a different Actual account, by id."""
    try:
        account_id = int(request.form.get("account_id", ""))
    except ValueError:
        return redirect(url_for("bank") + "?error=" + quote("Invalid account."))
    target_id = (request.form.get("actual_account_id") or "").strip()
    account = db.get_bank_account(account_id)
    if not account:
        return redirect(url_for("bank") + "?error=" + quote("That bank account no longer exists."))
    available = _actual_accounts()
    if not available:
        return redirect(url_for("bank") + "?error=" + quote(
            "Could not reach Actual Budget to check the account. Please try again."))
    target = next((a for a in available if a["id"] == target_id), None)
    if not target or target["closed"]:
        return redirect(url_for("bank") + "?error=" + quote(
            "That account is not an open account in Actual Budget. Please choose another."))
    # Two bank accounts writing into one Actual account would merge two
    # balances and double up transfers between them.
    # Stripe payouts share a bank's account on purpose, either way round.
    holder = None if account.get("sync_mode") == "payouts" else next(
        (a for a in db.get_all_bank_accounts()
         if a["id"] != account_id and a.get("actual_account_id") == target_id
         and a.get("sync_mode") != "payouts"), None)
    if holder:
        return redirect(url_for("bank") + "?error=" + quote(
            '"%s" already receives transactions from %s. Each Actual Budget account can only '
            'be synced by one bank account.' % (target["name"], holder.get("bank_name") or "another bank")))
    if account.get("actual_account_id") == target_id:
        db.update_bank_account_field(account_id, "actual_account", target["name"])
        return redirect(url_for("bank"))
    if account.get("sync_mode") == "payouts":
        _remove_payout_rows(account)
    db.update_bank_account_field(account_id, "actual_account_id", target_id)
    db.update_bank_account_field(account_id, "actual_account", target["name"])
    # Pending transactions were imported into the previous account. Left in
    # the state, their booked versions would look for them in the new one,
    # not find them and be skipped as deleted. Cleared, they import as new.
    from .. import sync as sync_mod
    state = sync_mod._load_state()
    acct_state = state.get("accounts", {}).get(str(account_id))
    if acct_state and acct_state.get("pending_map"):
        acct_state["pending_map"] = {}
        sync_mod._save_state(state)
    logger.info('Bank account %s now syncs into "%s" (was "%s")',
                account_id, target["name"], account.get("actual_account"))
    return redirect(url_for("bank"))

# ---------------------------------------------------------------------------
# Connect (bank OAuth)
# ---------------------------------------------------------------------------

@app.route("/bank", methods=["GET", "POST"])
def bank():
    if request.method == "GET" and config.is_connected():
        _start_iban_lookup()
    # /callback and other flows redirect here with ?error=<message>
    error    = request.args.get("error")
    notice   = request.args.get("notice")
    auth_url = None

    if request.method == "POST":
        action = request.form.get("action")

        if action == "upload_pem":
            pem_file = request.files.get("pem_file")
            app_id   = request.form.get("eb_app_id", "").strip()
            if not pem_file or not pem_file.filename:
                error = "Please select a .pem file."
            elif not app_id:
                error = "Application ID is required."
            else:
                pem_content = pem_file.read().decode("utf-8", errors="ignore").strip()
                if "PRIVATE KEY" not in pem_content:
                    error = "This doesn't look like a valid .pem file. Make sure you upload the private key file from Enable Banking."
                else:
                    db.set_setting("eb_pem_content", pem_content)
                    db.set_setting("eb_app_id", app_id)
                    config.set("EB_APPLICATION_ID", app_id)
                    return redirect(url_for("bank"))

        elif action == "start":
            bank_name       = request.form.get("bank_name", "").strip()
            bank_country    = request.form.get("bank_country", "").strip()
            actual_account  = request.form.get("actual_account", "").strip()
            start_sync_date = request.form.get("start_sync_date", "").strip()
            psu_type        = request.form.get("psu_type", "personal").strip()
            if not bank_name or not bank_country:
                error = "Please select a bank."
            elif not actual_account:
                error = "Please enter the Actual Budget account name."
            else:
                current_accounts = db.get_all_bank_accounts()
                error = _ensure_global_bank_capacity(current_accounts, new_seats=1)
            if not error:
                # Validate that the account exists in Actual Budget
                try:
                    from actual import Actual
                    from actual.queries import get_accounts
                    from ..sync import ensure_actual_compat_patches
                    ensure_actual_compat_patches()
                    with Actual(base_url=config.ACTUAL_URL, password=config.ACTUAL_PASSWORD,
                                encryption_password=config.ACTUAL_ENCRYPTION_PASSWORD or None,
                                file=config.ACTUAL_SYNC_ID, data_dir="/data/actual-cache") as actual:
                        actual_names = [a.name for a in get_accounts(actual.session)]
                    if actual_account not in actual_names:
                        close_matches = [n for n in actual_names if actual_account.lower() in n.lower() or n.lower() in actual_account.lower()]
                        hint = f" Did you mean: {', '.join(close_matches)}?" if close_matches else f" Available accounts: {', '.join(actual_names)}." if actual_names else ""
                        error = f"Account \"{actual_account}\" not found in Actual Budget.{hint}"
                except Exception as e:
                    logger.warning("Could not validate Actual account: %s", e)
                if not error:
                    db.set_setting("pending_reauth_account_id", "")
                    config.set("EB_BANK_NAME", bank_name)
                    config.set("EB_BANK_COUNTRY", bank_country)
                    db.set_setting("pending_actual_account", actual_account)
                    db.set_setting("pending_bank_name", bank_name)
                    db.set_setting("pending_bank_country", bank_country)
                    db.set_setting("pending_start_sync_date", start_sync_date)
                    # A fresh attempt invalidates any leftover picker state from
                    # an earlier, abandoned auth, re-bind or add.
                    for key in ["pending_auth_session_id", "pending_auth_accounts", "pending_auth_valid_until",
                                "pending_rebind", "pending_add_from_session"]:
                        db.set_setting(key, "")
                    try:
                        # Update BRIDGE_BANK_URL from current request so the OAuth
                        # callback redirects back through the same scheme (HTTPS via Caddy)
                        scheme = request.headers.get("X-Forwarded-Proto", request.scheme)
                        host   = request.headers.get("X-Forwarded-Host", request.host)
                        config.set("BRIDGE_BANK_URL", f"{scheme}://{host}")
                        from .. import enablebanking, relay
                        result   = enablebanking.start_auth(bank_name, bank_country, psu_type=psu_type)
                        auth_url = result["url"]
                        relay.launch(_relay_complete)
                    except Exception as e:
                        error = f"Could not start bank connection: {e}"

        elif action == "connect_provider":
            provider_name  = request.form.get("provider_name", "").strip()
            actual_account = request.form.get("actual_account", "").strip()
            if not provider_name:
                error = "Please select a provider."
            elif not actual_account:
                error = "Please enter the Actual Budget account name."
            else:
                current_accounts = db.get_all_bank_accounts()
                error = _ensure_global_bank_capacity(current_accounts, new_seats=1)
            if not error:
                # Collect credentials from form
                from ..providers import get_provider, PROVIDERS
                if provider_name not in PROVIDERS:
                    error = f"Unknown provider: {provider_name}"
                else:
                    provider = get_provider(provider_name)
                    credentials = {}
                    for field in provider.credential_fields:
                        val = request.form.get(f"cred_{field['key']}", "").strip()
                        if not val:
                            error = f"{field['label']} is required."
                            break
                        credentials[field["key"]] = val

                if not error:
                    # Validate credentials
                    try:
                        valid = provider.validate_credentials(credentials)
                        if not valid:
                            error = f"Could not connect to {provider.display_name}. Please check your credentials."
                    except Exception as e:
                        error = f"Could not validate {provider.display_name} credentials: {e}"

                if not error:
                    # Validate Actual Budget account exists
                    try:
                        from actual import Actual
                        from actual.queries import get_accounts
                        from ..sync import ensure_actual_compat_patches
                        ensure_actual_compat_patches()
                        with Actual(base_url=config.ACTUAL_URL, password=config.ACTUAL_PASSWORD,
                                    encryption_password=config.ACTUAL_ENCRYPTION_PASSWORD or None,
                                    file=config.ACTUAL_SYNC_ID, data_dir="/data/actual-cache") as actual:
                            actual_names = [a.name for a in get_accounts(actual.session)]
                        if actual_account not in actual_names:
                            close_matches = [n for n in actual_names if actual_account.lower() in n.lower() or n.lower() in actual_account.lower()]
                            hint = f" Did you mean: {', '.join(close_matches)}?" if close_matches else f" Available accounts: {', '.join(actual_names)}." if actual_names else ""
                            error = f"Account \"{actual_account}\" not found in Actual Budget.{hint}"
                    except Exception as e:
                        logger.warning("Could not validate Actual account: %s", e)

                if not error:
                    from .. import crypto
                    encrypted = crypto.encrypt_credentials(credentials)
                    account_id = db.add_bank_account(
                        session_id="",
                        account_uid="",
                        bank_name=provider.display_name,
                        bank_country="",
                        actual_account=actual_account,
                        provider=provider_name,
                        provider_credentials=encrypted,
                        sync_mode="balance",
                    )
                    account = db.get_bank_account(account_id)
                    seat_error = _claim_bank_seat(account)
                    if seat_error:
                        db.remove_bank_account(account_id)
                        error = seat_error
                    else:
                        _start_scheduler_if_ready()
                        threading.Thread(target=sync.run, daemon=True).start()
                        return redirect(url_for("bank", success=1))

        elif action == "connect_payouts":
            error = _connect_payouts(request.form)
            if not error:
                _start_scheduler_if_ready()
                threading.Thread(target=sync.run, daemon=True).start()
                return redirect(url_for("bank", success=1))

        elif action == "cancel":
            _mark_auth_cancelled()
            for key in ["pending_session_id", "pending_actual_account", "pending_bank_name",
                        "pending_bank_country", "pending_reauth_account_id",
                        "pending_auth_session_id", "pending_auth_accounts", "pending_auth_valid_until",
                        "pending_session_state", "pending_relay_privkey", "pending_relay_pubkey",
                        "pending_session_started_at", "auth_relay_note", "pending_rebind",
                        "pending_add_from_session"]:
                db.set_setting(key, "")
            return redirect(url_for("bank"))

    all_accounts = db.get_all_bank_accounts()
    bank_seat_error, bank_seat_result = _get_bank_seat_error(all_accounts)
    days_left    = _get_days_left()
    success      = request.args.get("success")
    released     = request.args.get("released")
    pem_ready    = bool(db.get_setting("eb_pem_content") or __import__('os').path.exists("/data/private.pem"))

    # Fetch bank account limit from licence API
    bank_account_limit = int((bank_seat_result or {}).get("limit") or _get_bank_account_limit())
    bank_seat_usage = int((bank_seat_result or {}).get("used") or len(all_accounts))
    other_machine_seats = int((bank_seat_result or {}).get("other_machine_seats") or 0)

    from ..providers import get_all_providers
    balance_providers = get_all_providers()

    _mark_sync_failures(all_accounts)

    return render_template("bank.html",
        error=error,
        notice=notice,
        success=success,
        released=released,
        bank_seat_error=bank_seat_error,
        split_banks=_split_session_banks(all_accounts),
        connected_banks=_connected_banks(all_accounts),
        picker_kind=_pending_picker_kind(),
        pending_bank_name=db.get_setting("pending_bank_name"),
        auth_url=auth_url,
        all_accounts=all_accounts,
        days_left=days_left,
        pem_ready=pem_ready,
        eb_app_id=config.EB_APPLICATION_ID or db.get_setting("eb_app_id"),
        bank_account_limit=bank_account_limit,
        bank_seat_usage=bank_seat_usage,
        other_machine_seats=other_machine_seats,
        bank_slot_url=f"https://buy.stripe.com/00waEQ6subzF0PZ9EBcMM05?client_reference_id={config.LICENCE_KEY}",
        today=__import__('datetime').date.today().isoformat(),
        active="bank",
        balance_providers=balance_providers,
    )

# ---------------------------------------------------------------------------
# Release slots held by a previous installation
# ---------------------------------------------------------------------------

@app.route("/bank/release-other-machines", methods=["POST"])
def release_other_machines():
    result = licence.deactivate_other_machines()
    if not result.get("ok"):
        return redirect(url_for("bank") + "?error=" + (result.get("error") or "Could not release slots."))
    # Re-sync so the stored seat-limit error clears immediately
    _sync_bank_seats(db.get_all_bank_accounts())
    removed = int(result.get("removed_seats") or 0)
    logger.info("User released %d slot(s) from previous installations", removed)
    return redirect(url_for("bank", released=removed))

# ---------------------------------------------------------------------------
# Re-authorise existing bank
# ---------------------------------------------------------------------------

@app.route("/bank/reauthorise", methods=["POST"])
def reauthorise():
    account_id = request.form.get("account_id", "").strip()
    bank_name    = request.form.get("bank_name", "").strip()
    bank_country = request.form.get("bank_country", "").strip()
    if not bank_name or not bank_country:
        return redirect(url_for("bank"))
    # Catch license problems before sending the user to their bank; otherwise
    # the auth succeeds at the bank and only fails afterwards, invisibly.
    lic = licence.validate()
    if not lic.get("valid"):
        return redirect(url_for("bank") + "?error=" + (lic.get("error") or "Your license could not be validated. Renew it to re-authorize your bank."))
    try:
        db.set_setting("pending_reauth_account_id", account_id)
        db.set_setting("pending_bank_name", bank_name)
        db.set_setting("pending_bank_country", bank_country)
        # A re-bind or add abandoned earlier must not steer this auth's picker.
        for key in ["pending_auth_session_id", "pending_auth_accounts", "pending_auth_valid_until",
                    "pending_rebind", "pending_add_from_session"]:
            db.set_setting(key, "")
        scheme = request.headers.get("X-Forwarded-Proto", request.scheme)
        host   = request.headers.get("X-Forwarded-Host", request.host)
        config.set("BRIDGE_BANK_URL", f"{scheme}://{host}")
        from .. import enablebanking, relay
        result   = enablebanking.start_auth(bank_name, bank_country)
        auth_url = result["url"]
        relay.launch(_relay_complete)
    except Exception as e:
        logger.error("Failed to start reauth: %s", e)
        return redirect(url_for("bank") + f"?error=Could not start re-authorization: {e}")

    all_accounts = db.get_all_bank_accounts()
    bank_seat_error, bank_seat_result = _get_bank_seat_error(all_accounts)
    bank_account_limit = int((bank_seat_result or {}).get("limit") or _get_bank_account_limit())
    bank_seat_usage = int((bank_seat_result or {}).get("used") or len(all_accounts))
    other_machine_seats = int((bank_seat_result or {}).get("other_machine_seats") or 0)

    from ..providers import get_all_providers
    balance_providers = get_all_providers()

    return render_template("bank.html",
        error=None,
        success=None,
        auth_url=auth_url,
        bank_seat_error=bank_seat_error,
        split_banks=_split_session_banks(all_accounts),
        connected_banks=_connected_banks(all_accounts),
        all_accounts=all_accounts,
        pem_ready=True,
        eb_app_id=config.EB_APPLICATION_ID or db.get_setting("eb_app_id"),
        bank_account_limit=bank_account_limit,
        bank_seat_usage=bank_seat_usage,
        other_machine_seats=other_machine_seats,
        bank_slot_url=f"https://buy.stripe.com/00waEQ6subzF0PZ9EBcMM05?client_reference_id={config.LICENCE_KEY}",
        today=__import__('datetime').date.today().isoformat(),
        active="bank",
        balance_providers=balance_providers,
    )

# ---------------------------------------------------------------------------
# Re-bind a bank whose accounts drifted onto different sessions
# ---------------------------------------------------------------------------

def _nothing_to_rebind_message(bank_name, candidates):
    """Why a re-bind found nothing to move, without claiming more than is known.

    `candidates` are the _rebind_candidates triples, none of them offered.
    """
    if not candidates:
        return "Nothing is left to re-bind at %s: its accounts are all on the newest connection." % bank_name
    stale_names = [row.get("actual_account") or "" for row, _targets, _matched in candidates]
    refused = any(row.get("auth_refused") for row, _targets, _matched in candidates)
    # Empty targets everywhere means the newest session holds nothing these
    # accounts could be; anything else is only what Bridge Bank can tell.
    certain = not any(targets for _row, targets, _matched in candidates)
    names = ", ".join(stale_names[:-1]) + " and " + stale_names[-1] if len(stale_names) > 1 else stale_names[0]
    one = len(stale_names) == 1
    it = "it" if one else "them"
    cover = "does not cover" if certain else "does not seem to cover"
    if refused:
        return ("Nothing to re-bind at %s: your newest connection there %s %s, so re-binding cannot "
                "repair %s. Re-authorize %s instead, and if the bank asks which accounts to share, "
                "include every account you sync from it." % (bank_name, cover, names, it, it))
    return ("Nothing to re-bind at %s: %s %s on %s that your newest one %s, so there is nothing to "
            "move. That is normal at banks that authorize each account or profile on its own, such "
            "as a personal and a business profile."
            % (bank_name, names, "is" if one else "are",
               "a separate connection" if one else "separate connections", cover))

@app.route("/bank/rebind", methods=["POST"])
def rebind():
    """Point the accounts left on an older session at one bank back at its newest one.

    The surviving authorisation already covers those accounts, so nothing has
    to be authorised again and no SCA is spent. That matters at a bank
    allowing only one active consent, where starting a fresh auth to repair
    one account is exactly what breaks the next one. From here the ordinary
    re-auth mapping screen does the rest, offering only what _rebind_offered
    allows, and a bank whose sessions are separate connections by design is
    told so instead of being offered a move that would mix two accounts.
    """
    bank_name    = request.form.get("bank_name", "").strip()
    bank_country = request.form.get("bank_country", "").strip()
    rows = [a for a in db.get_all_bank_accounts()
            if a.get("sync_mode") != "balance"
            and a.get("bank_name") == bank_name
            and a.get("bank_country") == bank_country
            and a.get("session_id")]
    if len({r["session_id"] for r in rows}) < 2:
        return redirect(url_for("bank") + "?error=" + quote(
            "There is nothing to re-bind at this bank."))
    newest = max(rows, key=sync.session_rank)
    try:
        from .. import enablebanking
        session = enablebanking.get_session(newest["session_id"])
    except Exception as e:
        logger.error("Could not read session %s for re-bind: %s", newest["session_id"], e)
        return redirect(url_for("bank") + "?error=" + quote(
            "Could not read the newest connection for this bank (%s). If the bank has revoked "
            "that one too, re-authorize instead." % e))
    accounts = session.get("accounts") or []
    if not accounts:
        return redirect(url_for("bank") + "?error=" + quote(
            "The newest connection for this bank does not list any accounts, so there is "
            "nothing to re-bind to. Re-authorize instead."))
    _remember_session_accounts(newest["session_id"], accounts)
    candidates = _rebind_candidates(bank_name, bank_country, newest["session_id"], accounts,
                                    look_up_older=True)
    if not any(_rebind_offered(*c) for c in candidates):
        return redirect(url_for("bank") + "?notice=" + quote(
            _nothing_to_rebind_message(bank_name, candidates)))
    import json
    db.set_setting("pending_auth_session_id", newest["session_id"])
    db.set_setting("pending_auth_accounts", json.dumps(accounts))
    db.set_setting("pending_auth_valid_until",
                   session.get("valid_until") or newest.get("session_expiry") or "")
    db.set_setting("pending_reauth_account_id", str(newest["id"]))
    db.set_setting("pending_bank_name", bank_name)
    db.set_setting("pending_bank_country", bank_country)
    db.set_setting("pending_rebind", "1")
    db.set_setting("pending_add_from_session", "")
    return redirect(url_for("pick_account"))

@app.route("/bank/add-from-connection", methods=["POST"])
def add_from_connection():
    """Connect another account using the authorisation this bank already has.

    A second authorisation is exactly what breaks a bank that allows only one
    active consent, and the stored session usually already covers every
    account the user holds there. So the accounts that are not connected yet
    are picked off that session instead of being bought with a new SCA.
    """
    bank_name    = request.form.get("bank_name", "").strip()
    bank_country = request.form.get("bank_country", "").strip()
    rows = [a for a in db.get_all_bank_accounts()
            if a.get("sync_mode") != "balance"
            and a.get("bank_name") == bank_name
            and a.get("bank_country") == bank_country
            and a.get("session_id")]
    if not rows:
        return redirect(url_for("bank") + "?error=" + quote(
            "There is no existing connection at this bank to add an account from."))
    newest = max(rows, key=sync.session_rank)
    try:
        from .. import enablebanking
        session = enablebanking.get_session(newest["session_id"])
    except Exception as e:
        logger.error("Could not read session %s to add an account: %s", newest["session_id"], e)
        return redirect(url_for("bank") + "?error=" + quote(
            "Could not read your existing connection at this bank (%s). Connect the bank "
            "again to authorize a new one." % e))
    _remember_session_accounts(newest["session_id"], session.get("accounts") or [])
    taken = {r.get("account_uid") for r in rows}
    unused = [a for a in (session.get("accounts") or [])
              if _account_uid_of(a) and _account_uid_of(a) not in taken]
    if not unused:
        return redirect(url_for("bank") + "?error=" + quote(
            "Every account covered by your existing %s connection is already connected. "
            "Connecting a different one needs a new authorization, which at a bank that "
            "allows only one active connection would revoke this one." % bank_name))
    capacity_error = _ensure_global_bank_capacity(db.get_all_bank_accounts(), new_seats=1)
    if capacity_error:
        return redirect(url_for("bank") + "?error=" + quote(capacity_error))
    import json
    # No pending re-auth: these become new accounts, so the picker offers them
    # the same way it offers the accounts of a fresh authorisation.
    db.set_setting("pending_reauth_account_id", "")
    db.set_setting("pending_actual_account", "")
    db.set_setting("pending_start_sync_date", request.form.get("start_sync_date", "").strip())
    db.set_setting("pending_bank_name", bank_name)
    db.set_setting("pending_bank_country", bank_country)
    db.set_setting("pending_auth_session_id", newest["session_id"])
    db.set_setting("pending_auth_accounts", json.dumps(unused))
    db.set_setting("pending_auth_valid_until",
                   session.get("valid_until") or newest.get("session_expiry") or "")
    db.set_setting("pending_add_from_session", "1")
    db.set_setting("pending_rebind", "")
    return redirect(url_for("pick_account"))

# ---------------------------------------------------------------------------
# OAuth callback
# ---------------------------------------------------------------------------

def _save_bank_account(session_id, account_uid, valid_until):
    reauth_account_id = (db.get_setting("pending_reauth_account_id") or "").strip()
    actual_account  = db.get_setting("pending_actual_account") or config.ACTUAL_ACCOUNT
    bank_name       = db.get_setting("pending_bank_name") or config.EB_BANK_NAME
    bank_country    = db.get_setting("pending_bank_country") or config.EB_BANK_COUNTRY
    start_sync_date = db.get_setting("pending_start_sync_date") or ""
    account_id = None
    if reauth_account_id:
        account_id = int(reauth_account_id)
        db.update_bank_account_field(account_id, "session_id", session_id)
        db.update_bank_account_field(account_id, "account_uid", account_uid)
        db.update_bank_account_field(account_id, "session_expiry", valid_until)
        db.update_bank_account_field(account_id, "bank_name", bank_name)
        db.update_bank_account_field(account_id, "bank_country", bank_country)
    else:
        capacity_error = _ensure_global_bank_capacity(db.get_all_bank_accounts(), new_seats=1)
        if capacity_error:
            raise ValueError(capacity_error)
        account_id = db.add_bank_account(
            session_id=session_id,
            account_uid=account_uid,
            bank_name=bank_name,
            bank_country=bank_country,
            actual_account=actual_account,
            session_expiry=valid_until,
            start_sync_date=start_sync_date,
        )
    account = db.get_bank_account(account_id)
    seat_error = _claim_bank_seat(account)
    if seat_error:
        if not reauth_account_id and account_id:
            db.remove_bank_account(account_id)
        raise ValueError(seat_error)
    # Clear pending settings
    for key in ["pending_actual_account", "pending_bank_name", "pending_bank_country",
                "pending_start_sync_date", "pending_session_state", "pending_session_valid_until",
                "pending_reauth_account_id", "pending_relay_privkey", "pending_relay_pubkey",
                "pending_session_started_at", "auth_relay_note", "pending_rebind",
                "pending_add_from_session"]:
        db.set_setting(key, "")
    _start_scheduler_if_ready()
    threading.Thread(target=sync.run, daemon=True).start()

def _save_bank_accounts(session_id, selections, valid_until):
    """Create one row per selected bank account, all sharing one authorisation.

    Connecting accounts one at a time costs one authorisation each, and at a
    bank that allows only one active consent the second revokes the first, so
    the account connected first goes dead while still looking connected. One
    session covering every account is the only shape that survives there.

    `selections` is a list of (account_uid, actual_account) pairs already
    validated against the accounts this session returned.
    """
    bank_name       = db.get_setting("pending_bank_name") or config.EB_BANK_NAME
    bank_country    = db.get_setting("pending_bank_country") or config.EB_BANK_COUNTRY
    start_sync_date = db.get_setting("pending_start_sync_date") or ""
    capacity_error = _ensure_global_bank_capacity(db.get_all_bank_accounts(),
                                                  new_seats=len(selections))
    if capacity_error:
        raise ValueError(capacity_error)
    created = []
    try:
        for account_uid, actual_account in selections:
            account_id = db.add_bank_account(
                session_id=session_id,
                account_uid=account_uid,
                bank_name=bank_name,
                bank_country=bank_country,
                actual_account=actual_account,
                session_expiry=valid_until,
                start_sync_date=start_sync_date,
            )
            created.append(account_id)
            seat_error = _claim_bank_seat(db.get_bank_account(account_id))
            if seat_error:
                raise ValueError(seat_error)
    except Exception:
        # Half a connection is worse than none: the rows that did land would
        # hold seats and sync, hiding the fact that the rest never connected.
        for account_id in created:
            db.remove_bank_account(account_id)
        raise
    for key in ["pending_actual_account", "pending_bank_name", "pending_bank_country",
                "pending_start_sync_date", "pending_session_state", "pending_session_valid_until",
                "pending_reauth_account_id", "pending_relay_privkey", "pending_relay_pubkey",
                "pending_session_started_at", "auth_relay_note", "pending_rebind",
                "pending_add_from_session"]:
        db.set_setting(key, "")
    _start_scheduler_if_ready()
    threading.Thread(target=sync.run, daemon=True).start()

NO_ACCOUNTS_ERROR = ("Your bank did not return any accounts. This may happen if you declined "
                     "account access during authorization, or if the selected account type is not "
                     "supported by your bank through open banking. Please try again and make sure "
                     "to approve access to at least one account.")

GENERIC_CANCEL_MESSAGE = "Bank connection was canceled or denied."

# OAuth codes that genuinely mean "the person said no", as opposed to the bank
# refusing the request on its own account.
USER_CANCEL_ERRORS = {"auth_cancelled", "access_denied", "cancelled", "user_cancelled"}

def _auth_refusal_message(error="", detail=""):
    """User-facing reason an auth attempt came back without a code.

    Anything that is not an explicit cancellation is the bank refusing, and
    saying which one it was matters: a blanket "cancelled or denied" reads as
    user error, and sends people back to re-authorise a connection the bank is
    actively rejecting."""
    reason = (detail or "").strip() or (error or "").strip()
    if not reason or reason in USER_CANCEL_ERRORS:
        return GENERIC_CANCEL_MESSAGE
    return ("Your bank refused the connection (%s). That is a refusal at the bank rather than "
            "a Bridge Bank error, so trying again right away usually fails the same way. "
            "Wait a while, check whether your bank lists Enable Banking under its third-party "
            "access settings, then try once more." % reason[:160])

def _mark_auth_cancelled(error="", detail=""):
    message = _auth_refusal_message(error, detail)
    if db.compare_and_swap_setting("auth_flow_status", "pending", "in_progress"):
        db.set_setting("auth_flow_outcome", "cancelled")
        db.set_setting("auth_flow_message", message)
        db.set_setting("auth_flow_status", "done")
        return
    # The relay poller usually wins this race, and it can only ever report a
    # generic cancellation. The browser redirect is the one carrying the bank's
    # reason, so let it replace that message instead of losing the only
    # diagnosis this failure produces.
    if (message != GENERIC_CANCEL_MESSAGE
            and db.get_setting("auth_flow_status") == "done"
            and db.get_setting("auth_flow_outcome") == "cancelled"):
        db.set_setting("auth_flow_message", message)

def _complete_auth_from_code(code, state, source="web"):
    """Single entry point for finishing a bank auth, shared by the browser
    /callback route and the relay poller. Returns (outcome, message).

    Outcomes: success, picker, error, retryable, in_progress, stale, cancelled.
    A SQLite compare-and-swap on auth_flow_status guarantees the single-use
    code is exchanged at most once when the browser redirect and the relay
    poller race; the loser is routed by the recorded outcome instead of
    surfacing a false failure. "retryable" means the exchange failed before
    the code was consumed, so the attempt reverts to pending and another
    delivery of the same code can still succeed.
    """
    state_id = state.split("|")[-1] if state else ""
    flow_id  = db.get_setting("auth_flow_state_id")
    if not state_id:
        return ("stale", "")
    if state_id != flow_id:
        # An attempt started before this release has no flow id; adopt it so
        # in-flight auths keep working across the update. The adopt itself is
        # a compare-and-swap so two concurrent deliveries cannot both reset
        # the status and double-exchange the code.
        if flow_id or db.get_setting("pending_session_state") != state_id:
            return ("stale", "")
        if db.compare_and_swap_setting("auth_flow_state_id", "", state_id):
            db.compare_and_swap_setting("auth_flow_status", "", "pending")
        elif db.get_setting("auth_flow_state_id") != state_id:
            return ("stale", "")
    if db.get_setting("auth_flow_status") == "done":
        return (db.get_setting("auth_flow_outcome") or "error", db.get_setting("auth_flow_message"))
    if not db.compare_and_swap_setting("auth_flow_status", "pending", "in_progress"):
        if db.get_setting("auth_flow_status") == "done":
            return (db.get_setting("auth_flow_outcome") or "error", db.get_setting("auth_flow_message"))
        return ("in_progress", "")

    def _finish(outcome, message=""):
        db.set_setting("auth_flow_outcome", outcome)
        db.set_setting("auth_flow_message", message)
        db.set_setting("auth_flow_status", "done")
        return (outcome, message)

    from .. import enablebanking
    try:
        result = enablebanking.complete_auth(code=code, state=state)
    except Exception as e:
        # The exchange itself failed, so the code may still be unused. Revert
        # to pending so the manual browser button or the poller can retry.
        logger.error("Bank auth exchange failed (%s): %s", source, e)
        diag.problem("Bank", f"Consent could not be finished ({sync._error_kind(e)}), it can be tried again")
        db.set_setting("auth_flow_message", str(e))
        db.compare_and_swap_setting("auth_flow_status", "in_progress", "pending")
        return ("retryable", str(e))
    try:
        if not result:
            logger.warning("Auth completion (%s): bank returned no accounts", source)
            return _finish("error", NO_ACCOUNTS_ERROR)
        accounts = result["accounts"]
        logger.info("Auth completed via %s: %d account(s), session=%s", source, len(accounts), result["session_id"])
        _note_consent_given(len(accounts), result.get("valid_until", ""))
        _remember_session_accounts(result["session_id"], accounts)
        if len(accounts) == 1:
            account_uid = accounts[0].get("uid") or accounts[0].get("account_uid") or accounts[0].get("resource_id")
            logger.info("Auto-connecting single account uid=%s", account_uid)
            _save_bank_account(result["session_id"], account_uid, result.get("valid_until", ""))
            return _finish("success")
        import json
        logger.info("Multiple accounts — account picker required")
        db.set_setting("pending_auth_session_id", result["session_id"])
        db.set_setting("pending_auth_accounts", json.dumps(accounts))
        db.set_setting("pending_auth_valid_until", result.get("valid_until", ""))
        return _finish("picker")
    except Exception as e:
        # The code was consumed by the exchange, so a retry cannot succeed;
        # record the real failure (for example a seat-limit error).
        logger.error("Bank auth completion failed after exchange (%s): %s", source, e)
        return _finish("error", str(e))

def _note_consent_given(count, valid_until):
    bank = db.get_setting("pending_bank_name") or "Bank"
    until = ""
    try:
        from datetime import datetime as _dt, timezone as _tz
        end = _dt.fromisoformat(str(valid_until).replace("Z", "+00:00"))
        if end.tzinfo is None:
            end = end.replace(tzinfo=_tz.utc)
        until = f", good until {diag.format_date(end.timestamp(), config.TIMEZONE)}"
    except (TypeError, ValueError):
        pass
    diag.note("Bank", f"{bank}: consent given for {count} account{'s' if count != 1 else ''}{until}")

def _relay_complete(code, state):
    return _complete_auth_from_code(code, state, source="relay")

@app.route("/callback")
def callback():
    code  = request.args.get("code", "")
    state = request.args.get("state", "")
    error = request.args.get("error")
    if error or not code:
        detail = request.args.get("error_description", "")
        logger.warning("Callback received error=%s detail=%s code=%s", error, detail or "-", bool(code))
        # Only cancel the pending attempt when the request proves it belongs to
        # it (state match); a stray or forged hit must not kill a live auth.
        cancel_id = state.split("|")[-1] if state else ""
        if cancel_id and cancel_id == db.get_setting("auth_flow_state_id"):
            _mark_auth_cancelled(error, detail)
        message = _auth_refusal_message(error, detail)
        if message == GENERIC_CANCEL_MESSAGE:
            message += " Please try again."
        # The bank's own text lands in here, so it has to be encoded: a stray
        # "&" or "#" would otherwise cut the message off at that character.
        return redirect(url_for("bank") + "?error=" + quote(message))
    outcome, message = _complete_auth_from_code(code, state, source="web")
    if outcome == "success":
        return redirect(url_for("status"))
    if outcome == "picker":
        return redirect(url_for("pick_account"))
    if outcome == "in_progress":
        # The relay poller is finishing this auth right now; the bank page
        # shows live progress and flips when it lands.
        return redirect(url_for("bank"))
    if outcome == "stale":
        return redirect(url_for("bank") + "?error=This bank connection link has expired. Please start the connection again.")
    if outcome == "cancelled":
        # Prefer the reason recorded when the attempt was cancelled; it may
        # carry the bank's own refusal text, which is more use than the
        # generic wording.
        return redirect(url_for("bank") + "?error=" + quote(message or (GENERIC_CANCEL_MESSAGE + " Please try again.")))
    return redirect(url_for("bank") + "?error=Bank connection failed: " + (message or "unknown error") + ". If this keeps happening, please download your log from the Diagnostics page and send it to support@bridgebank.app.")

def _account_uid_of(acct):
    return acct.get("uid") or acct.get("account_uid") or acct.get("resource_id")

def _picker_label(acct, index):
    iban = acct.get("iban")
    if iban and len(iban) >= 8:
        return "%s •••• %s" % (iban[:4], iban[-4:])
    return acct.get("account_name") or acct.get("owner_name") or ("Account %d" % index)

def _decorate_picker_accounts(accounts):
    """Fill in iban/uid/label for accounts returned by Enable Banking."""
    for i, acct in enumerate(accounts, start=1):
        # Extract IBAN from various Enable Banking response formats
        if not acct.get("iban"):
            aid = acct.get("account_id")
            if isinstance(aid, dict):
                acct["iban"] = aid.get("iban") or aid.get("IBAN")
            if not acct.get("iban"):
                # Check all_account_ids for an IBAN-scheme entry
                for alt in acct.get("all_account_ids", []):
                    if isinstance(alt, dict) and alt.get("identification"):
                        scheme = (alt.get("scheme_name") or "").upper()
                        if scheme == "IBAN" or (not acct.get("iban") and len(alt["identification"]) >= 15 and alt["identification"][:2].isalpha()):
                            acct["iban"] = alt["identification"]
                            break
        acct["_uid"] = _account_uid_of(acct)
        acct["_label"] = _picker_label(acct, i)
    return accounts

def _reauth_sibling_accounts():
    """Stored transaction accounts held at the bank currently being re-authorised.

    Enable Banking account uids are scoped to their session, so when one auth
    covers several accounts they must all be refreshed together; refreshing only
    the re-authorised one leaves its siblings pointing at a uid whose session is
    no longer authorised (the bank then rejects every request).
    """
    reauth_id = (db.get_setting("pending_reauth_account_id") or "").strip()
    if not reauth_id:
        return []
    try:
        target = db.get_bank_account(int(reauth_id))
    except (TypeError, ValueError):
        return []
    if not target:
        return []
    return [
        a for a in db.get_all_bank_accounts()
        if a.get("sync_mode") != "balance"
        and a.get("bank_name") == target.get("bank_name")
        and a.get("bank_country") == target.get("bank_country")
    ]

def _mapping_rows(accounts):
    """The stored accounts the mapping screen asks about, each with what it may take.

    Returns (row, options, matched) triples. A re-authorisation remaps every
    account at the bank onto its new session. A re-bind only moves the ones
    _rebind_offered allows, and never onto an account a stored row already
    uses: offering those is how two Bridge Bank accounts end up importing one
    bank account.
    """
    if db.get_setting("pending_rebind") == "1":
        candidates = _rebind_candidates(db.get_setting("pending_bank_name"),
                                        db.get_setting("pending_bank_country"),
                                        db.get_setting("pending_auth_session_id"), accounts)
        return [c for c in candidates if _rebind_offered(*c)]
    siblings = _reauth_sibling_accounts()
    sibling_ids = {s["id"] for s in siblings}
    elsewhere = {a.get("account_uid") for a in db.get_all_bank_accounts()
                 if a["id"] not in sibling_ids and a.get("account_uid")}
    options = [a for a in accounts if a.get("_uid") not in elsewhere]
    return [(s, options, False) for s in siblings]

def _pending_picker_kind():
    """Which flow left the account picker waiting, for the "Almost done" banners."""
    if not db.get_setting("pending_auth_accounts"):
        return ""
    if db.get_setting("pending_rebind") == "1":
        return "rebind"
    if db.get_setting("pending_add_from_session") == "1":
        return "add"
    return "auth"

# What /bank/rebind leaves for the mapping screen.
REBIND_PENDING_KEYS = ("pending_auth_session_id", "pending_auth_accounts", "pending_auth_valid_until",
                       "pending_reauth_account_id", "pending_bank_name", "pending_bank_country",
                       "pending_rebind")

@app.route("/pick-account")
def pick_account():
    import json
    accounts_json = db.get_setting("pending_auth_accounts")
    if not accounts_json:
        return redirect(url_for("bank"))
    accounts = _decorate_picker_accounts(json.loads(accounts_json))
    logger.info("Account picker shown with %d account(s)", len(accounts))
    # When a re-auth covers several stored accounts at the same bank, map each
    # one instead of connecting a single account and orphaning the rest.
    siblings = _reauth_sibling_accounts()
    mapping_rows = _mapping_rows(accounts)
    rebinding = db.get_setting("pending_rebind") == "1"
    if rebinding:
        # A re-bind reuses a session that is already live, so the mapping
        # screen has to engage even when that session reports only one account
        # back. With nothing left to move (fixed or disconnected since), the
        # pending re-bind is stale and would only keep the banner up.
        if not mapping_rows:
            bank_name = db.get_setting("pending_bank_name")
            notice = _nothing_to_rebind_message(bank_name, _rebind_candidates(
                bank_name, db.get_setting("pending_bank_country"),
                db.get_setting("pending_auth_session_id"), accounts))
            for key in REBIND_PENDING_KEYS:
                db.set_setting(key, "")
            return redirect(url_for("bank") + "?notice=" + quote(notice))
        mapping_mode = True
    else:
        mapping_mode = len(siblings) > 1 and len(accounts) > 1
    # Nothing stored to re-authorise means this is a first connection, and
    # every account the bank returned can be taken from this one authorisation
    # instead of costing an authorisation each.
    # Adding from a connection the user already has must reach the same screen
    # even when a single account is left over, since that flow has no Actual
    # Budget account name behind it yet.
    adding_from_session = db.get_setting("pending_add_from_session") == "1"
    multi_mode = not siblings and (len(accounts) > 1 or adding_from_session)
    return render_template("pick_account.html", accounts=accounts, active="bank",
                           picker_session_id=db.get_setting("pending_auth_session_id"),
                           mapping_mode=mapping_mode, mapping_rows=mapping_rows,
                           multi_mode=multi_mode, rebinding=rebinding,
                           adding_from_session=adding_from_session,
                           pending_bank_name=db.get_setting("pending_bank_name"),
                           default_actual=db.get_setting("pending_actual_account"),
                           error=request.args.get("error"))

def _save_reauth_mapping(session_id, valid_until, mapping):
    """Refresh session and uid for several accounts of one bank from one auth.

    `mapping` is a list of (account_id, account_uid) pairs already validated
    against the accounts the new session returned.
    """
    bank_name    = db.get_setting("pending_bank_name") or config.EB_BANK_NAME
    bank_country = db.get_setting("pending_bank_country") or config.EB_BANK_COUNTRY
    for account_id, account_uid in mapping:
        db.update_bank_account_field(account_id, "session_id", session_id)
        db.update_bank_account_field(account_id, "account_uid", account_uid)
        db.update_bank_account_field(account_id, "session_expiry", valid_until)
        if bank_name:
            db.update_bank_account_field(account_id, "bank_name", bank_name)
        if bank_country:
            db.update_bank_account_field(account_id, "bank_country", bank_country)
    for account_id, _uid in mapping:
        seat_error = _claim_bank_seat(db.get_bank_account(account_id))
        if seat_error:
            raise ValueError(seat_error)
    for key in ["pending_actual_account", "pending_bank_name", "pending_bank_country",
                "pending_start_sync_date", "pending_session_state", "pending_session_valid_until",
                "pending_reauth_account_id", "pending_relay_privkey", "pending_relay_pubkey",
                "pending_session_started_at", "auth_relay_note", "pending_rebind",
                "pending_add_from_session"]:
        db.set_setting(key, "")
    _start_scheduler_if_ready()
    threading.Thread(target=sync.run, daemon=True).start()

@app.route("/pick-account", methods=["POST"])
def pick_account_post():
    import json
    session_id  = db.get_setting("pending_auth_session_id")
    valid_until = db.get_setting("pending_auth_valid_until")
    # A picker form from an earlier attempt must not consume a newer
    # attempt's session (the relay poller can refresh these in the background).
    submitted_session = request.form.get("session_id", "")
    if submitted_session and submitted_session != session_id:
        return redirect(url_for("pick_account"))

    if request.form.get("mapping_mode") == "1":
        accounts = _decorate_picker_accounts(json.loads(db.get_setting("pending_auth_accounts") or "[]"))
        valid_uids = {a["_uid"] for a in accounts if a.get("_uid")}
        mapping = []
        used = set()
        allowed = {}
        names = {}
        for row, options, _matched in _mapping_rows(accounts):
            uid = (request.form.get("map_%s" % row["id"]) or "").strip()
            if not uid:
                continue
            # Only ever write a uid this session actually returned, and never
            # point two stored accounts at the same one.
            if uid not in valid_uids:
                return redirect(url_for("pick_account") + "?error=That account is no longer part of this authorization. Please try again.")
            if uid in used:
                return redirect(url_for("pick_account") + "?error=Each bank account can only be linked to one Bridge Bank account. Please review your selection.")
            used.add(uid)
            allowed[row["id"]] = {o["_uid"] for o in options}
            names[row["id"]] = row.get("actual_account")
            mapping.append((row["id"], uid))
        if not mapping:
            return redirect(url_for("pick_account") + "?error=Please choose at least one account to reconnect.")
        # Nor at one a stored account keeps using: a row left on "Do not
        # reconnect" still imports that bank account, so linking a second row
        # to it lands the same transactions in two Actual accounts. Rows being
        # remapped in this same form are free to trade theirs.
        stored = db.get_all_bank_accounts()
        remapped = {account_id for account_id, _uid in mapping}
        for account_id, uid in mapping:
            holder = next((a for a in stored if a.get("account_uid") == uid
                           and a["id"] != account_id and a["id"] not in remapped), None)
            if holder:
                return redirect(url_for("pick_account") + "?error=" + quote(
                    'That bank account already syncs into "%s". Each bank account can only be '
                    'linked to one Bridge Bank account.' % holder.get("actual_account")))
            if uid not in allowed[account_id]:
                return redirect(url_for("pick_account") + "?error=" + quote(
                    'That bank account cannot be linked to "%s". Please review your selection.'
                    % names[account_id]))
        try:
            _save_reauth_mapping(session_id, valid_until, mapping)
        except Exception as e:
            return redirect(url_for("bank") + "?error=" + str(e))
    elif request.form.get("multi_mode") == "1":
        accounts = _decorate_picker_accounts(json.loads(db.get_setting("pending_auth_accounts") or "[]"))
        valid_uids = {a["_uid"] for a in accounts if a.get("_uid")}
        selections = []
        chosen_names = set()
        for uid in request.form.getlist("account_uid"):
            uid = (uid or "").strip()
            if uid not in valid_uids:
                return redirect(url_for("pick_account") + "?error=That account is not part of this authorization. Please try again.")
            name = (request.form.get("actual_%s" % uid) or "").strip()
            if not name:
                return redirect(url_for("pick_account") + "?error=Please name the Actual Budget account for every bank account you selected.")
            # Two bank accounts writing into one Actual account would merge two
            # balances and double up transfers between them.
            if name.lower() in chosen_names:
                return redirect(url_for("pick_account") + "?error=Each bank account has to sync into a different Actual Budget account.")
            chosen_names.add(name.lower())
            selections.append((uid, name))
        if not selections:
            return redirect(url_for("pick_account") + "?error=Please choose at least one account to connect.")
        taken = {(a.get("actual_account") or "").lower() for a in db.get_all_bank_accounts()}
        clash = next((n for _uid, n in selections if n.lower() in taken), None)
        if clash:
            return redirect(url_for("pick_account") + "?error=" + quote(
                '"%s" is already connected to another account in Bridge Bank.' % clash))
        known = _actual_account_names()
        if known:
            missing = [n for _uid, n in selections if n not in known]
            if missing:
                return redirect(url_for("pick_account") + "?error=" + quote(
                    "Not found in Actual Budget: %s. Available accounts: %s."
                    % (", ".join(missing), ", ".join(known))))
        try:
            _save_bank_accounts(session_id, selections, valid_until)
        except Exception as e:
            return redirect(url_for("bank") + "?error=" + quote(str(e)))
    else:
        account_uid = request.form.get("account_uid")
        if not account_uid:
            return redirect(url_for("pick_account"))
        try:
            _save_bank_account(session_id, account_uid, valid_until)
        except Exception as e:
            return redirect(url_for("bank") + "?error=" + str(e))

    for key in ["pending_auth_session_id", "pending_auth_accounts", "pending_auth_valid_until"]:
        db.set_setting(key, "")
    return redirect(url_for("status"))

# ---------------------------------------------------------------------------
# Status
# ---------------------------------------------------------------------------

def _last_run_failure_messages(window_seconds=600):
    """Distinct failure messages from the most recent sync cycle.

    A scheduled cycle spans ~1-2 min, so everything within `window_seconds` of
    the newest log entry is treated as "the last run". Used for both the status
    banner and per-account status on the Bank page.
    """
    from datetime import datetime as _dt
    recent = db.get_recent_syncs(limit=50)
    if not recent:
        return []
    try:
        newest = _dt.fromisoformat(recent[0]["ran_at"])
    except Exception:
        newest = None
    failures = []
    seen = set()
    for r in recent:
        try:
            t = _dt.fromisoformat(r["ran_at"])
        except Exception:
            continue
        if newest is not None and (newest - t).total_seconds() > window_seconds:
            break
        msg = (r.get("message") or "").strip()
        if r["status"] == "failure" and msg and msg not in seen:
            seen.add(msg)
            failures.append(msg)
    return failures

@app.route("/status")
def status():
    if not config.is_configured():
        return redirect(url_for("setup_license"))
    if not config.is_connected():
        return redirect(url_for("bank"))
    _start_iban_lookup()

    page         = request.args.get("page", 1, type=int)
    log_data     = db.get_sync_log_page(page=page, per_page=5)
    syncs        = log_data["syncs"]
    all_accounts = db.get_all_bank_accounts()
    bank_seat_error, bank_seat_result = _get_bank_seat_error(all_accounts)
    days_left    = _get_days_left()
    last_sync    = db.get_last_sync()
    act_info     = licence.get_activation_info()

    license_sync_failed = False
    val = licence.validate()
    if not val.get("valid") and not val.get("offline"):
        license_sync_failed = True

    # Accounts that failed on the most recent sync cycle (shown as a banner).
    last_run_failures = _last_run_failure_messages()

    # Fun stats
    import random
    all_syncs = db.get_recent_syncs(limit=9999)
    # Streak: group entries by sync run (within 30s of each other), count runs with at least one success
    streak = 0
    recent = db.get_recent_syncs(limit=200)
    if recent:
        from datetime import datetime
        runs = []
        current_run = [recent[0]]
        for r in recent[1:]:
            try:
                t1 = datetime.fromisoformat(current_run[-1]["ran_at"])
                t2 = datetime.fromisoformat(r["ran_at"])
                if abs((t1 - t2).total_seconds()) < 5:
                    current_run.append(r)
                else:
                    runs.append(current_run)
                    current_run = [r]
            except Exception:
                runs.append(current_run)
                current_run = [r]
        runs.append(current_run)
        for run in runs:
            if any(e["status"] == "success" for e in run):
                streak += 1
            else:
                break
    total_tx = sum(r.get("tx_count", 0) for r in all_syncs if r["status"] == "success")

    fun_messages = [
        "Your finances are in good hands.",
        "Another day, another sync.",
        "Everything's running smoothly.",
        "Your bank called. They said everything's fine.",
        "Transactions delivered. You're welcome.",
        "Syncing like clockwork.",
        "Actual Budget is looking sharp.",
        "All quiet on the banking front.",
        "Nothing to worry about here.",
        "Your data, your machine, your peace of mind.",
    ]
    fun_message = random.choice(fun_messages)

    # Review prompt logic
    show_review_prompt = False
    if not act_info.get("is_trial", False) and not db.get_setting("review_dismissed") and not db.get_setting("review_submitted"):
        first_sync = db.get_first_sync_date()
        if first_sync:
            try:
                from datetime import datetime
                first_dt = datetime.fromisoformat(first_sync)
                if (datetime.now() - first_dt).days >= 7:
                    show_review_prompt = True
            except Exception:
                pass

    # One-time note about Bridge Budget, until it's dismissed or opened.
    show_budget_notice = not db.get_setting("budget_notice_dismissed")

    return render_template("status.html",
        syncs=syncs,
        all_accounts=all_accounts,
        picker_kind=_pending_picker_kind(),
        pending_bank_name=db.get_setting("pending_bank_name"),
        days_left=days_left,
        last_sync=last_sync,
        sync_time=config.sync_time(),
        sync_frequency=str(config.sync_frequency()),
        auto_link_transfers=_config_bool("AUTO_LINK_TRANSFERS", True),
        iban_in_notes=_config_bool("IBAN_IN_NOTES", False),
        sync_times=_get_sync_times(),
        timezone=config.TIMEZONE or "",
        notify_email=config.NOTIFY_EMAIL,
        activation_usage=act_info["usage"],
        activation_limit=act_info["limit"],
        is_trial=act_info.get("is_trial", False),
        trial_expires_at=act_info.get("expires_at", "")[:10] if act_info.get("expires_at") else None,
        license_sync_failed=license_sync_failed,
        license_limit_reached=(license_sync_failed and act_info["usage"] >= act_info["limit"] and act_info["limit"] > 0),
        last_run_failures=last_run_failures,
        bank_seat_error=bank_seat_error,
        bank_seat_usage=(bank_seat_result or {}).get("used", act_info.get("bank_seat_usage", 0)),
        bank_account_limit=(bank_seat_result or {}).get("limit", act_info.get("bank_account_limit", 2)),
        page=log_data["page"],
        total_pages=log_data["total_pages"],
        active="status",
        update_available=db.get_setting("update_available") == "1",
        total_tx=total_tx,
        streak=streak,
        fun_message=fun_message,
        show_review_prompt=show_review_prompt,
        show_budget_notice=show_budget_notice,
        license_key=config.LICENCE_KEY,
    )

# ---------------------------------------------------------------------------
# License deactivate
# ---------------------------------------------------------------------------

@app.route("/sync/clear", methods=["POST"])
def clear_sync_log():
    db.clear_sync_log()
    return redirect(url_for("status"))

@app.route("/settings/deactivate", methods=["POST"])
def deactivate_license():
    result = licence.deactivate()
    if result["success"]:
        config.set("LICENCE_KEY", "")
        return redirect(url_for("setup_license"))
    return redirect(url_for("status"))

# ---------------------------------------------------------------------------
# Sync now
# ---------------------------------------------------------------------------

_sync_running = False


def _holder_for_sync():
    """The account holder's details for a sync a person asked for.

    Bridge Budget's Sync now sends the person's IP address and browser in the
    body. Bridge Bank's own Sync now buttons come straight from a browser, so
    their request carries both. Anything else (a script, an older Bridge
    Budget calling from its server) syncs unattended as before.
    """
    data = request.get_json(silent=True) or {}
    ip = data.get("psu_ip") if isinstance(data, dict) else None
    ua = data.get("psu_user_agent") if isinstance(data, dict) else None
    if not ip:
        browser = request.headers.get("User-Agent") or ""
        if browser.startswith("Mozilla/"):
            forwarded = (request.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
            ip = forwarded or request.remote_addr or ""
            ua = browser
    return sync.holder_headers(str(ip or ""), str(ua or ""))


@app.route("/sync/now", methods=["POST"])
def sync_now():
    global _sync_running
    holder = _holder_for_sync()
    _sync_running = True
    def _run():
        global _sync_running
        try:
            sync.run(holder=holder, trigger="Sync now")
        finally:
            _sync_running = False
    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"ok": True})

@app.route("/sync/account", methods=["POST"])
def sync_account():
    global _sync_running
    account_id = request.form.get("account_id", "").strip()
    try:
        aid = int(account_id)
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "Invalid account."}), 400
    if not db.get_bank_account(aid):
        return jsonify({"ok": False, "error": "Account not found."}), 404
    if _sync_running:
        return jsonify({"ok": False, "error": "A sync is already running. Please wait for it to finish."}), 409
    holder = _holder_for_sync()
    _sync_running = True
    def _run():
        global _sync_running
        try:
            sync.run(only_account_id=aid, holder=holder, trigger="Sync now, one account")
        finally:
            _sync_running = False
    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"ok": True})

@app.route("/api/sync-status")
def sync_status():
    return jsonify({"running": _sync_running})

# ---------------------------------------------------------------------------
# Review
# ---------------------------------------------------------------------------

@app.route("/budget-notice/dismiss", methods=["POST"])
def budget_notice_dismiss():
    db.set_setting("budget_notice_dismissed", "1")
    return ("", 204)

@app.route("/review/dismiss", methods=["POST"])
def review_dismiss():
    db.set_setting("review_dismissed", "1")
    return redirect(url_for("status"))

@app.route("/review/submit", methods=["POST"])
def review_submit():
    import requests as _requests
    rating = request.form.get("rating", "").strip()
    review_text = request.form.get("review", "").strip()
    name = request.form.get("name", "").strip()
    key = config.LICENCE_KEY
    if not rating or not review_text or not key:
        return redirect(url_for("status"))
    try:
        resp = _requests.post("https://api.bridgebank.app/review", json={
            "license_key": key,
            "name": name or None,
            "rating": int(rating),
            "review": review_text,
        }, timeout=10)
        if resp.status_code in (200, 201):
            db.set_setting("review_submitted", "1")
        else:
            logger.warning("Review submit failed: %s %s", resp.status_code, resp.text)
            # Still mark as submitted to avoid nagging on API errors
            db.set_setting("review_submitted", "1")
    except Exception as e:
        logger.error("Review submit error: %s", e)
        db.set_setting("review_submitted", "1")
    return redirect(url_for("status"))


# ---------------------------------------------------------------------------
# Disconnect
# ---------------------------------------------------------------------------

@app.route("/bank/reset-pem")
def reset_pem():
    db.set_setting("eb_pem_content", "")
    db.set_setting("eb_app_id", "")
    return redirect(url_for("bank"))

@app.route("/disconnect", methods=["POST"])
def disconnect():
    account_id = request.form.get("account_id")
    if account_id:
        account = db.get_bank_account(int(account_id))
        if account and account.get("sync_mode") == "payouts":
            _remove_payout_rows(account)
        db.remove_bank_account(int(account_id))
        result = _sync_bank_seats(db.get_all_bank_accounts())
        if not result.get("ok") and not result.get("network") and account:
            logger.warning("Failed to release bank seat for %s: %s", account.get("bank_name"), result.get("error"))
    return redirect(url_for("bank"))

@app.route("/toggle-skip-pending", methods=["POST"])
def toggle_skip_pending():
    account_id = request.form.get("account_id")
    if account_id:
        skip = "1" if request.form.get("skip_pending") == "1" else "0"
        db.update_bank_account_field(int(account_id), "skip_pending", skip)
        logger.info("Set skip_pending=%s for account %s", skip, account_id)
    return redirect(url_for("bank"))

@app.route("/toggle-transaction-date", methods=["POST"])
def toggle_transaction_date():
    account_id = request.form.get("account_id")
    if account_id:
        prefer = "1" if request.form.get("prefer_transaction_date") == "1" else "0"
        db.update_bank_account_field(int(account_id), "prefer_transaction_date", prefer)
        logger.info("Set prefer_transaction_date=%s for account %s", prefer, account_id)
    return redirect(url_for("bank"))

@app.route("/reset-sync", methods=["POST"])
def reset_sync():
    account_id = request.form.get("account_id")
    reset_date = request.form.get("reset_date", "").strip()
    if account_id:
        from .. import sync as sync_mod
        state = sync_mod._load_state()
        acct_state = state.get("accounts", {})
        if account_id in acct_state:
            del acct_state[account_id]
            sync_mod._save_state(state)
        if reset_date:
            db.update_bank_account_field(int(account_id), "start_sync_date", reset_date)
        logger.info("Reset sync state for account %s (start_date=%s)", account_id, reset_date)
    return redirect(url_for("bank"))

# ---------------------------------------------------------------------------
# Logs
# ---------------------------------------------------------------------------

_sanitize_logs = sanitize_logs

LOG_FILE = "/data/bridge-bank.log"

def _tail_log_file(max_lines):
    """Return the last max_lines lines from the app log file (including the
    previous rotation if the current file is short). None if no file exists."""
    chunks = []
    for path in (LOG_FILE + ".1", LOG_FILE):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                chunks.append(f.read())
        except OSError:
            continue
    if not chunks:
        return None
    all_lines = "".join(chunks).splitlines()
    return "\n".join(all_lines[-max_lines:]) + "\n"

@app.route("/api/logs")
def api_logs():
    """Return recent application logs for debugging.

    Reads the rotating log file written by main.py. Falls back to the docker
    CLI only for installs still running an image from before file logging
    existed (the old approach needed a mounted docker socket and broke
    without one)."""
    try:
        lines = int(request.args.get("lines", "200"))
    except ValueError:
        lines = 200
    try:
        output = _tail_log_file(lines)
        if output is None:
            import subprocess
            result = subprocess.run(
                ["docker", "logs", "--tail", str(lines), CONTAINER_NAME],
                capture_output=True, text=True, timeout=10
            )
            # docker logs sends output to stderr
            output = result.stdout + result.stderr
        return jsonify({"logs": _sanitize_logs(output), "version": APP_VERSION})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ---------------------------------------------------------------------------
# Diagnostics
# ---------------------------------------------------------------------------

def _read_log_text():
    """Both log files in full (about 3 MB at most), oldest first."""
    chunks = []
    for path in (LOG_FILE + ".1", LOG_FILE):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                chunks.append(f.read())
        except OSError:
            continue
    return "".join(chunks)

def _memory_now():
    """This process's resident memory, from /proc on Linux (the container)."""
    try:
        with open("/proc/self/status") as f:
            for row in f:
                if row.startswith("VmRSS:"):
                    return f"{int(row.split()[1]) // 1024} MB"
    except OSError:
        pass
    return "Unknown"

def _fact_version():
    arch, variant = _docker_arch()
    where = "Docker" if os.path.exists("/.dockerenv") else "not in Docker"
    import platform
    return f"v{APP_VERSION} ({where}, {platform.system().lower()}/{arch}{'/' + variant if variant else ''})"

def _fact_license():
    if not config.LICENCE_KEY:
        return "Not set up"
    info = licence.get_activation_info()
    if info.get("is_trial"):
        ends = (info.get("expires_at") or "")[:10]
        if ends:
            from datetime import datetime as _dt, timezone as _tz
            ends = diag.format_date(_dt.fromisoformat(ends).replace(tzinfo=_tz.utc).timestamp())
        return f"Trial{', ends ' + ends if ends else ''}"
    state = "Active" if db.get_setting("licence_validated") else "Not checked yet"
    return f"{state}, {info.get('usage', 0)} of {info.get('limit', 0)} machines"

def _fact_actual():
    if not config.ACTUAL_URL:
        return "Not set up"
    from importlib.metadata import version as _pkg_version
    try:
        actualpy = f"actualpy {_pkg_version('actualpy')}"
    except Exception:
        actualpy = "actualpy unknown"
    import requests as _requests
    try:
        r = _requests.get(config.ACTUAL_URL.rstrip("/") + "/info", timeout=4)
    except Exception as e:
        return f"Not reachable ({type(e).__name__}), {actualpy}"
    if r.status_code != 200:
        return f"Not reachable (HTTP {r.status_code}), {actualpy}"
    try:
        server_version = (r.json().get("build") or {}).get("version") or ""
    except Exception:
        server_version = ""
    return f"Reachable{', Actual ' + server_version if server_version else ''}, {actualpy}"

def _fact_accounts():
    accounts = db.get_all_bank_accounts()
    if not accounts:
        return "None connected"
    banks = {a.get("bank_name") or a.get("provider") or "" for a in accounts}
    text = (f"{len(accounts)} account{'s' if len(accounts) != 1 else ''} at "
            f"{len(banks)} bank{'s' if len(banks) != 1 else ''}")
    ends = []
    from datetime import datetime as _dt, timezone as _tz
    for a in accounts:
        try:
            end = _dt.fromisoformat(str(a.get("session_expiry") or "").replace("Z", "+00:00"))
        except ValueError:
            continue
        ends.append(end if end.tzinfo else end.replace(tzinfo=_tz.utc))
    if ends:
        text += f", consent good until {diag.format_date(min(ends).timestamp(), config.TIMEZONE)}"
    return text

def _fact_last_sync():
    import json as _json
    try:
        last = _json.loads(db.get_setting("diag_last_sync") or "{}")
    except ValueError:
        last = {}
    if not last:
        return "None since this update" if db.get_last_sync() else "No sync yet"
    if last.get("ok"):
        head = "All accounts fine"
    elif last.get("accounts"):
        head = f"{last.get('failed', 0)} of {last['accounts']} accounts failed"
    else:
        head = last.get("text") or "Stopped"
    return (f"{head}, {last.get('new', 0)} new, {last.get('seconds', 0)} s, "
            f"at {diag.format_when(last.get('at', 0), config.TIMEZONE)}")

def _fact_next_sync():
    frequency = config.sync_frequency()
    if frequency == 0:
        return "Manual only"
    import schedule, time as _time
    from .. import scheduler
    idle = schedule.idle_seconds() if schedule.get_jobs() else None
    if idle is None or not scheduler.is_alive():
        return f"Not scheduled yet (every {frequency} hours)"
    return f"{diag.format_when(_time.time() + max(idle, 0), config.TIMEZONE)} (every {frequency} hours)"

_DIAG_FACTS = (
    ("Version", _fact_version),
    ("License", _fact_license),
    ("Actual Budget", _fact_actual),
    ("Bank accounts", _fact_accounts),
    ("Last sync", _fact_last_sync),
    ("Next sync", _fact_next_sync),
    ("Memory now", _memory_now),
)

def _diag_facts():
    """The About card. Each fact stands alone so one slow or failing check
    can't take the page down. Never the Actual address, keys or the email."""
    facts = []
    for label, read in _DIAG_FACTS:
        try:
            value = read()
        except Exception:
            logger.debug("Diagnostics fact %s failed", label, exc_info=True)
            value = "Unknown"
        facts.append([label, diag.safe(value)])
    return facts

def _diag_switches():
    import time as _time
    now = _time.time()
    out = []
    for area, (title, hint) in diag.DETAILED.items():
        until = diag.detailed_until(area, now)
        out.append({
            "area": area,
            "title": title,
            "hint": hint,
            "on": until is not None,
            "until": f"On until {diag.format_when(until, config.TIMEZONE, now)}" if until else "",
        })
    return out

def _diag_lines():
    lines = diag.parse(_read_log_text(), since=diag.cleared_at())
    tz = config.TIMEZONE
    return [[diag.format_time(at, tz), area, text] for at, area, text in lines]

@app.route("/diagnostics")
def diagnostics():
    # No setup redirects: this page matters most when setup is what's failing.
    return render_template("diagnostics.html", active="diagnostics", switches=_diag_switches())

@app.route("/api/diagnostics")
def api_diagnostics():
    return jsonify({"facts": _diag_facts(), "lines": _diag_lines(), "switches": _diag_switches(),
                    "version": APP_VERSION})

@app.route("/api/diagnostics/detailed", methods=["POST"])
def api_diagnostics_detailed():
    data = request.get_json(silent=True) or {}
    area = data.get("area")
    if area not in diag.DETAILED:
        return jsonify({"error": "Unknown area."}), 400
    diag.set_detailed(area, bool(data.get("on")))
    return jsonify({"switches": _diag_switches()})

@app.route("/api/diagnostics/clear", methods=["POST"])
def api_diagnostics_clear():
    diag.clear()
    return jsonify({"ok": True})

# ---------------------------------------------------------------------------
# Banks
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Update preference + self-update
# ---------------------------------------------------------------------------

@app.route("/update/check", methods=["GET"])
def update_check():
    import subprocess, os
    from .. import version_check
    repo = IMAGE_NAME.split(":")[0]
    tag = IMAGE_NAME.split(":")[1] if ":" in IMAGE_NAME else "latest"

    # Version-tag comparison via Docker Hub — needs no docker socket. This is
    # the safety net for installs where the socket mount is broken or missing:
    # they used to get a false "up to date" here and stayed stale forever.
    version_available, latest = version_check.update_available_by_version(APP_VERSION, repo)

    if not os.path.exists("/var/run/docker.sock"):
        diag.note("License", f"Update check: {'v' + latest + ' is out' if version_available else 'up to date'}")
        return jsonify({"available": version_available, "current": APP_VERSION, "latest": latest})
    try:
        import requests as _req
        token_resp = _req.get(f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull", timeout=5)
        token = token_resp.json().get("token", "")
        remote_digests = _remote_image_digests(repo, tag, token)
        local_digests = _local_image_digests(IMAGE_NAME)

        container_image = subprocess.run(
            ["docker", "inspect", "--format", "{{.Image}}", CONTAINER_NAME],
            capture_output=True, text=True, timeout=10
        )
        pulled_image_id = subprocess.run(
            ["docker", "inspect", "--format", "{{.Id}}", IMAGE_NAME],
            capture_output=True, text=True, timeout=10
        )
        running_image_id = container_image.stdout.strip() if container_image.returncode == 0 else ""
        local_image_id = pulled_image_id.stdout.strip() if pulled_image_id.returncode == 0 else ""
        container_outdated = bool(running_image_id and local_image_id and running_image_id != local_image_id)
        image_outdated = bool(remote_digests and local_digests and remote_digests.isdisjoint(local_digests))
        available = image_outdated or container_outdated or version_available
        logger.info(
            "Update check: remote=%s local=%s container=%s pulled=%s version_available=%s available=%s",
            ",".join(sorted(remote_digests))[:40],
            ",".join(sorted(local_digests))[:40],
            running_image_id[:20],
            local_image_id[:20],
            version_available,
            available,
        )
        diag.note("License", "Update check: a newer version is out" if available else "Update check: up to date")
        return jsonify({"available": available, "current": APP_VERSION, "latest": latest})
    except Exception as e:
        logger.warning("Update check failed: %s", e)
        diag.problem("License", f"Update check failed ({sync._error_kind(e)})")
        return jsonify({"available": version_available, "current": APP_VERSION, "latest": latest})

@app.route("/update/run", methods=["POST"])
def update_run():
    # Try Watchtower first (new setup), fall back to helper container (old setup)
    import requests as _requests
    try:
        # Current nickfedor/watchtower only accepts POST here (GET gets a 405);
        # older builds only accepted GET, so retry with GET when POST is refused.
        url = "http://bridge-bank-watchtower:8080/v1/update"
        headers = {"Authorization": "Bearer bridge-bank-update"}
        resp = _requests.post(url, headers=headers, params={"async": "true"}, timeout=120)
        if resp.status_code in (404, 405):
            resp = _requests.get(url, headers=headers, timeout=120)
        logger.info("Watchtower update response: %s %s", resp.status_code, resp.text.strip())
        diag.note("License", f"Update asked for (Watchtower answered HTTP {resp.status_code})")
        if resp.status_code in (200, 202):
            db.set_setting("update_available", "0")
            return jsonify({"updating": True})
    except Exception:
        logger.info("Watchtower not available, falling back to helper container")
    # Fallback: pull image and spawn a helper container to run docker compose
    import subprocess, os, json as _json
    if not os.path.exists("/var/run/docker.sock"):
        return jsonify({"error": "Could not update automatically (no docker socket). "
                        "On your server, run: docker compose pull && docker compose up -d"}), 400
    try:
        subprocess.run(["docker", "pull", IMAGE_NAME], capture_output=True, text=True, timeout=120)
        mounts_json = subprocess.run(
            ["docker", "inspect", "--format", "{{json .Mounts}}", CONTAINER_NAME],
            capture_output=True, text=True, timeout=5
        ).stdout.strip()
        compose_host_path = ""
        for m in _json.loads(mounts_json or "[]"):
            if m.get("Destination") == "/compose":
                compose_host_path = m["Source"]
                break
        if not compose_host_path:
            return jsonify({"error": "Could not update. Try running: docker compose pull && docker compose up -d"}), 400
        compose_file = f"{compose_host_path}/docker-compose.yml"
        result = subprocess.run([
            "docker", "run", "-d", "--rm",
            "-v", "/var/run/docker.sock:/var/run/docker.sock",
            "-v", f"{compose_host_path}:{compose_host_path}:ro",
            IMAGE_NAME, "sh", "-c",
            f"sleep 2 && docker compose -f '{compose_file}' up -d --force-recreate",
        ], capture_output=True, text=True, timeout=15)
        if result.returncode != 0:
            logger.error("Failed to start update helper: %s", result.stderr.strip())
            diag.problem("License", "Update could not start (helper container refused)")
            return jsonify({"error": "Failed to start update. Try running: docker compose pull && docker compose up -d"}), 500
        db.set_setting("update_available", "0")
        diag.note("License", "Update started (helper container)")
        return jsonify({"updating": True})
    except Exception as e:
        logger.error("Fallback update failed: %s", e)
        diag.problem("License", f"Update failed ({type(e).__name__})")
        return jsonify({"error": str(e)}), 500

_banks_cache = None

@app.route("/banks")
def banks():
    global _banks_cache
    if _banks_cache is None:
        try:
            from .. import enablebanking
            _banks_cache = enablebanking.get_banks()
        except Exception as e:
            logger.error("Failed to fetch banks: %s", e)
            resp = jsonify([])
            resp.headers["Access-Control-Allow-Origin"] = "*"
            return resp
    resp = jsonify(_banks_cache)
    resp.headers["Access-Control-Allow-Origin"] = "*"
    return resp

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _get_sync_times():
    sync_time = config.sync_time()
    frequency = config.sync_frequency()
    if frequency == 0:
        return "Manual only"
    h, m = int(sync_time.split(":")[0]), int(sync_time.split(":")[1])
    times = []
    for i in range(0, 24, frequency):
        t_h = (h + i) % 24
        times.append(f"{t_h:02d}:{m:02d}")
    return ", ".join(times)

def _get_days_left():
    from .. import enablebanking
    return enablebanking.check_token_expiry()

def _start_scheduler_if_ready():
    if config.is_configured():
        try:
            from ..scheduler import start as start_scheduler
            threading.Thread(target=start_scheduler, daemon=True).start()
        except Exception as e:
            logger.warning("Could not start scheduler: %s", e)

def _note_started():
    import platform
    try:
        from importlib.metadata import version as _pkg_version
        actualpy = _pkg_version("actualpy")
    except Exception:
        actualpy = "unknown"
    diag.note("App", f"Started: Bridge Bank v{APP_VERSION}, Python {platform.python_version()}, actualpy {actualpy}")

def start(host="0.0.0.0", port=3000):
    _note_started()
    _start_scheduler_if_ready()
    try:
        from .. import relay
        relay.revive(_relay_complete)
    except Exception as e:
        logger.warning("Could not revive auth relay poller: %s", e)
    from .. import compose_scope
    compose_scope.schedule(
        120, container_name=CONTAINER_NAME, app_container="bridge-bank",
        watchtower_container="bridge-bank-watchtower", scope="bridge-bank",
        db=db, app_version=APP_VERSION,
    )
    app.run(host=host, port=port, debug=False, use_reloader=False)
