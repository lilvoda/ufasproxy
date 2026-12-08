#!/usr/bin/env bash
set -euo pipefail
umask 077

MODE="full"
if [[ "${1:-}" == "--state-only" ]]; then
  MODE="state"
fi

ENV_FILE="${ENV_FILE:-/etc/ufasproxy-induk/backup.env}"
if [[ -f "$ENV_FILE" ]]; then
  set -a
  source "$ENV_FILE"
  set +a
fi

APP_DIR="${APP_DIR:-/root/ufasproxy}"
if [[ ! -d "$APP_DIR/induk_data" && -d "/opt/ufasproxy/induk_data" ]]; then
  APP_DIR="/opt/ufasproxy"
fi
VPN_DIR="${VPN_DIR:-/root/ufasvpn}"
BACKUP_DIR="${BACKUP_DIR:-/root/ufasproxy_backups}"
LOCK_FILE="/run/lock/ufasproxy-backup.lock"

mkdir -p "$BACKUP_DIR" "$(dirname "$LOCK_FILE")"
exec 9>"$LOCK_FILE"
if [[ "$MODE" == "state" ]]; then
  if ! flock -n 9; then
    echo "[INFO] Full/other backup active, skipping overlapping 15m state run." >&2
    exit 0
  fi
else
  flock -w 300 9
fi

if [[ "$MODE" == "state" ]]; then
  OUT_TAR="$BACKUP_DIR/state_backup.tar.gz"
  PREV_TAR="$BACKUP_DIR/state_backup.prev.tar.gz"
  TMP_TAR="$BACKUP_DIR/.state_backup.tar.gz.tmp"
  TG_STATE="/etc/ufasproxy-induk/.backup_tg_state_state.json"
  TAR_NAME="state_backup.tar.gz"
  GIT_BRANCH="state"
  LABEL="ufasproxy Induk state backup (15m)"
else
  OUT_TAR="$BACKUP_DIR/server_backup.tar.gz"
  PREV_TAR="$BACKUP_DIR/server_backup.prev.tar.gz"
  TMP_TAR="$BACKUP_DIR/.server_backup.tar.gz.tmp"
  TG_STATE="/etc/ufasproxy-induk/.backup_tg_state.json"
  TAR_NAME="server_backup.tar.gz"
  GIT_BRANCH="main"
  LABEL="ufasproxy full server backup"
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/data/induk_data" "$STAGE/data/etc"

python3 - "$APP_DIR/induk_data/induk.db" "$STAGE/data/induk_data/induk.db" <<'PY'
import os, sqlite3, sys
src_p, dst_p = sys.argv[1], sys.argv[2]
if os.path.isfile(src_p):
    src = sqlite3.connect(src_p, timeout=15.0)
    try:
        try:
            if os.path.exists(dst_p):
                os.unlink(dst_p)
            src.execute("VACUUM INTO ?", (dst_p,))
        except Exception:
            if os.path.exists(dst_p):
                os.unlink(dst_p)
            dst = sqlite3.connect(dst_p)
            try:
                src.backup(dst)
            finally:
                dst.close()
    finally:
        src.close()
PY

for sub in vpn_pool vps_outputs files; do
  if [[ -d "$APP_DIR/induk_data/$sub" ]]; then
    cp -a "$APP_DIR/induk_data/$sub" "$STAGE/data/induk_data/"
  fi
done
if [[ -d "$APP_DIR/induk_data/jobs" ]]; then
  python3 - "$STAGE/data/induk_data/induk.db" "$APP_DIR/induk_data/jobs" "$STAGE/data/induk_data/jobs" "$MODE" <<'PY'
import os, shutil, sqlite3, sys, time
db_p, src_j, dst_j, mode = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
stale_jobs = set()
recent_cutoff = time.time() - 86400
old_any_cutoff = time.time() - 259200
txt_cutoff = time.time() - 3600
skip_txt_jobs = set()
if os.path.isfile(db_p):
    try:
        conn = sqlite3.connect(db_p)
        stale_jobs = {
            r[0] for r in conn.execute(
                "SELECT job_id FROM jobs WHERE (status IN ('DONE','ABORTED','FAILED','STOPPED') AND created_at < ?) OR created_at < ?",
                (recent_cutoff, old_any_cutoff),
            )
        }
        skip_txt_jobs = {
            r[0] for r in conn.execute(
                "SELECT job_id FROM jobs WHERE status IN ('DONE','ABORTED','FAILED','STOPPED') OR created_at < ?",
                (txt_cutoff,),
            )
        }
        conn.close()
    except Exception:
        stale_jobs = set()
        skip_txt_jobs = set()
for jid in os.listdir(src_j):
    sdir, ddir = os.path.join(src_j, jid), os.path.join(dst_j, jid)
    if not os.path.isdir(sdir):
        continue
    out_d = os.path.join(sdir, "outputs")
    has_done = os.path.isdir(out_d) and any(fn.endswith(".done") for fn in os.listdir(out_d))
    # State backup skips redundant >24h finished job archives (data already lives in induk.db + vps_outputs/)
    if mode == "state" and jid in stale_jobs:
        continue
    drop_txt = has_done or (jid in skip_txt_jobs)
    def _ignore(cur_dir, names, d=drop_txt, sd=sdir):
        if d and cur_dir == sd:
            return [n for n in names if n.endswith(".txt")]
        return []
    shutil.copytree(sdir, ddir, ignore=_ignore, dirs_exist_ok=True)
PY
fi

if [[ "$MODE" == "full" && -d "$VPN_DIR" ]]; then
  mkdir -p "$STAGE/data/ufasvpn"
  for d in "$VPN_DIR"/vpns-*; do
    [[ -d "$d" ]] && cp -a "$d" "$STAGE/data/ufasvpn/"
  done
fi

[[ -f "$APP_DIR/token.env" ]] && cp -a "$APP_DIR/token.env" "$STAGE/data/"
[[ -d /etc/ufasproxy-induk ]] && cp -a /etc/ufasproxy-induk "$STAGE/data/etc/"
for u in \
  /etc/systemd/system/ufasproxy.service \
  /etc/systemd/system/ufasproxy-induk.service \
  /etc/systemd/system/ufasproxy-backup.service \
  /etc/systemd/system/ufasproxy-backup.timer \
  /etc/systemd/system/ufasproxy-state-backup.service \
  /etc/systemd/system/ufasproxy-state-backup.timer; do
  [[ -f "$u" ]] && cp -a "$u" "$STAGE/data/etc/"
done

export GZIP=-9
tar -C "$STAGE/data" -czf "$TMP_TAR" .
chmod 600 "$TMP_TAR"
if [[ -s "$OUT_TAR" ]]; then cp -af "$OUT_TAR" "$PREV_TAR"; fi
mv -f "$TMP_TAR" "$OUT_TAR"

_append_under_cap() {
  local tar_p="$1"
  local cap="$2"
  local sz
  sz=$(stat -c%s "$tar_p")
  if (( sz <= cap )); then
    TG_PARTS+=("$tar_p")
    return 0
  fi
  shopt -s nullglob
  split -b 45M -d -a 3 "$tar_p" "${tar_p}.part"
  local parts=("${tar_p}.part"*)
  shopt -u nullglob
  if (( ${#parts[@]} > 0 )); then
    chmod 600 "${parts[@]}"
    TG_PARTS+=("${parts[@]}")
  fi
}

_pack_dir_sharded() {
  local src_sub="$1" rel_prefix="$2" prefix_name="$3" cap="$4" split_dir="$5"
  python3 - "$src_sub" "$rel_prefix" "$prefix_name" "$cap" "$split_dir" <<'PY'
import os, sys, tarfile
src_sub, rel_prefix, prefix_name, cap_s, split_dir = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
cap = int(cap_s)
entries = sorted(os.listdir(src_sub))
def _size(p):
    if os.path.isfile(p): return os.path.getsize(p)
    tot = 0
    for dp, _, fns in os.walk(p):
        for fn in fns: tot += os.path.getsize(os.path.join(dp, fn))
    return tot
batches, cur, cur_sz = [], [], 0
soft_raw_cap = int(cap * 0.9)
for e in entries:
    esz = _size(os.path.join(src_sub, e))
    if cur and cur_sz + esz > soft_raw_cap:
        batches.append(cur); cur, cur_sz = [], 0
    cur.append(e); cur_sz += esz
if cur:
    batches.append(cur)
for idx, items in enumerate(batches, 1):
    suffix = "" if len(batches) == 1 else f"_{idx}"
    out_p = os.path.join(split_dir, f"{prefix_name}{suffix}.tar.gz")
    with tarfile.open(out_p, "w:gz", compresslevel=9) as tf:
        for e in items:
            tf.add(os.path.join(src_sub, e), arcname=f"{rel_prefix}/{e}")
    os.chmod(out_p, 0o600)
    print(out_p)
PY
}

TG_CAP_BYTES=47185920
TG_PARTS=("$OUT_TAR")
if (( $(stat -c%s "$OUT_TAR") > TG_CAP_BYTES )); then
  SPLIT_DIR="$STAGE/tg_split"
  mkdir -p "$SPLIT_DIR"
  BASE_NAME="${TAR_NAME%.tar.gz}"
  EXTRA_TARS=()
  if [[ -d "$STAGE/data/induk_data/jobs" ]] && [[ -n "$(ls -A "$STAGE/data/induk_data/jobs" 2>/dev/null)" ]]; then
    while IFS= read -r jf; do [[ -n "$jf" ]] && EXTRA_TARS+=("$jf"); done < <(_pack_dir_sharded "$STAGE/data/induk_data/jobs" "./induk_data/jobs" "${BASE_NAME}_jobs" "$TG_CAP_BYTES" "$SPLIT_DIR")
    rm -rf "$STAGE/data/induk_data/jobs"
  fi
  CORE_TAR="$SPLIT_DIR/${TAR_NAME}"
  tar -C "$STAGE/data" -czf "$CORE_TAR" .
  chmod 600 "$CORE_TAR"
  if (( $(stat -c%s "$CORE_TAR") > TG_CAP_BYTES )) && [[ -d "$STAGE/data/induk_data/vps_outputs" ]] && [[ -n "$(ls -A "$STAGE/data/induk_data/vps_outputs" 2>/dev/null)" ]]; then
    while IFS= read -r of; do [[ -n "$of" ]] && EXTRA_TARS+=("$of"); done < <(_pack_dir_sharded "$STAGE/data/induk_data/vps_outputs" "./induk_data/vps_outputs" "${BASE_NAME}_outputs" "$TG_CAP_BYTES" "$SPLIT_DIR")
    rm -rf "$STAGE/data/induk_data/vps_outputs"
    tar -C "$STAGE/data" -czf "$CORE_TAR" .
    chmod 600 "$CORE_TAR"
  fi
  if (( $(stat -c%s "$CORE_TAR") > TG_CAP_BYTES )) && command -v xz >/dev/null 2>&1; then
    CORE_XZ="$SPLIT_DIR/${BASE_NAME}.tar.xz"
    tar -C "$STAGE/data" -cJf "$CORE_XZ" .
    chmod 600 "$CORE_XZ"
    if (( $(stat -c%s "$CORE_XZ") < $(stat -c%s "$CORE_TAR") )); then
      CORE_TAR="$CORE_XZ"
    fi
  fi
  TG_PARTS=()
  _append_under_cap "$CORE_TAR" "$TG_CAP_BYTES"
  for p in "${EXTRA_TARS[@]}"; do
    _append_under_cap "$p" "$TG_CAP_BYTES"
  done
fi

RC=0
if [[ -n "${BACKUP_GIT_REPO:-}" ]]; then
  GDIR="$STAGE/git_push"
  mkdir -p "$GDIR"
  git -C "$GDIR" init -q
  git -C "$GDIR" symbolic-ref HEAD "refs/heads/$GIT_BRANCH"
  git -C "$GDIR" config user.name "ufasproxy-backup"
  git -C "$GDIR" config user.email "backup@local"
  cp -a "$OUT_TAR" "$GDIR/$TAR_NAME"
  date -u +"%Y-%m-%dT%H:%M:%SZ" > "$GDIR/UPDATED_AT.txt"
  git -C "$GDIR" add "$TAR_NAME" UPDATED_AT.txt
  git -C "$GDIR" commit -q -m "Backup ($MODE) $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  if [[ -n "${BACKUP_GIT_TOKEN:-}" ]]; then
    ASK="$STAGE/askpass.sh"
    cat <<'AEOF' > "$ASK"
#!/usr/bin/env bash
case "${1:-}" in *Username*) echo "x-access-token" ;; *) echo "$BACKUP_GIT_TOKEN" ;; esac
AEOF
    chmod 700 "$ASK"
    if ! GIT_ASKPASS="$ASK" GIT_TERMINAL_PROMPT=0 git -C "$GDIR" push --force "$BACKUP_GIT_REPO" "${GIT_BRANCH}:${GIT_BRANCH}"; then
      echo "[WARN] Git backup push failed (continuing to Telegram backup)" >&2
      RC=1
    fi
  else
    if ! GIT_TERMINAL_PROMPT=0 git -C "$GDIR" push --force "$BACKUP_GIT_REPO" "${GIT_BRANCH}:${GIT_BRANCH}"; then
      echo "[WARN] Git backup push failed (continuing to Telegram backup)" >&2
      RC=1
    fi
  fi
fi

if [[ -n "${BACKUP_TG_TOKEN:-}" && -n "${BACKUP_TG_CHAT_ID:-}" ]]; then
  NEW_IDS_FILE="$STAGE/new_ids.txt"
  : > "$NEW_IDS_FILE"
  TOTAL_PARTS="${#TG_PARTS[@]}"
  IDX=0
  for PART_FILE in "${TG_PARTS[@]}"; do
    IDX=$((IDX + 1))
    PART_NAME="$(basename "$PART_FILE")"
    SZ_BYTES=$(stat -c%s "$PART_FILE")
    SZ_MB=$(python3 -c "print(f'{int($SZ_BYTES)/1048576:.1f}')")
    PART_TAG=""
    if (( TOTAL_PARTS > 1 )); then
      PART_TAG=" [${IDX}/${TOTAL_PARTS}: ${PART_NAME}]"
    fi
    CAPTION="${LABEL}${PART_TAG}
$(date -u '+%Y-%m-%d %H:%M:%S UTC') · ${SZ_MB} MB"
    RESP_FILE="$STAGE/tg_resp_${IDX}.json"
    if ! curl -sS --max-time 180 -K - \
      -F "chat_id=${BACKUP_TG_CHAT_ID}" \
      -F "document=@${PART_FILE};filename=${PART_NAME}" \
      -F "caption=${CAPTION}" \
      -o "$RESP_FILE" <<CURLCFG; then
url = "https://api.telegram.org/bot${BACKUP_TG_TOKEN}/sendDocument"
CURLCFG
      echo "[ERR] Telegram sendDocument curl failed (${PART_NAME})" >&2
      exit 1
    fi
    python3 - "$RESP_FILE" >> "$NEW_IDS_FILE" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as fh:
    data = json.load(fh)
if not data.get("ok"):
    raise SystemExit(f"Telegram sendDocument failed: {data.get('description', data)}")
print(int(data["result"]["message_id"]))
PY
  done
  python3 - "$NEW_IDS_FILE" "$TG_STATE" "$BACKUP_TG_CHAT_ID" <<'PY'
import json, os, sys, tempfile, urllib.error, urllib.request
ids_p, state_p, chat_id = sys.argv[1], sys.argv[2], sys.argv[3]
tok = os.environ["BACKUP_TG_TOKEN"]
with open(ids_p, "r", encoding="utf-8") as fh:
    new_ids = [int(ln.strip()) for ln in fh if ln.strip().isdigit()]
old_ids = []
if os.path.isfile(state_p):
    try:
        with open(state_p, "r", encoding="utf-8") as fh:
            st = json.load(fh)
        if str(st.get("chat_id", "")) == str(chat_id):
            if isinstance(st.get("message_ids"), list):
                old_ids = [int(x) for x in st["message_ids"] if str(x).isdigit()]
            elif st.get("message_id"):
                old_ids = [int(st["message_id"])]
    except Exception:
        old_ids = []
parent = os.path.dirname(os.path.abspath(state_p))
os.makedirs(parent, exist_ok=True)
fd, tmp = tempfile.mkstemp(dir=parent, prefix=".backup_tg_")
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump({"chat_id": str(chat_id), "message_id": new_ids[0], "message_ids": new_ids}, fh)
    os.chmod(tmp, 0o600)
    os.replace(tmp, state_p)
finally:
    if os.path.exists(tmp):
        os.unlink(tmp)
deleted_prev = 0
for old_id in old_ids:
    if old_id in new_ids:
        continue
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{tok}/deleteMessage",
        data=json.dumps({"chat_id": chat_id, "message_id": old_id}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            res = json.loads(r.read().decode("utf-8", "replace"))
            if res.get("ok"):
                deleted_prev += 1
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        if "message to delete not found" not in body.lower():
            print(f"[WARN] deleteMessage prev {old_id} failed: HTTP {exc.code}", file=sys.stderr)
    except Exception as exc:
        print(f"[WARN] deleteMessage prev {old_id} error: {type(exc).__name__}", file=sys.stderr)
print(f"[OK] Backup uploaded to Telegram: parts={len(new_ids)} new_msgs={new_ids}, deleted_prev={deleted_prev}")
PY
fi
exit "$RC"
