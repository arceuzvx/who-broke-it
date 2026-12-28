#!/usr/bin/env bash
# CLI smoke test: walks the ENTIRE live backend loop and prints pass/fail per step.
# Usage:
#   ./scripts/cli_smoke.sh                 # full loop incl. LLM investigation (slow: minutes)
#   SMOKE_SKIP_LLM=1 ./scripts/cli_smoke.sh  # skip the slow investigation stage
#   SMOKE_RESTART_TEST=1 ./scripts/cli_smoke.sh  # also restart the backend mid-chat to prove durable memory (needs docker)
# Requires: the stack running (docker compose up -d) and curl.

set -uo pipefail

BASE_URL="${BASE_URL:-http://localhost:8000}"
PY="${PY:-python3}"
PASS=0
FAIL=0
WARN=0
declare -a FAILED_STEPS=()

step() { echo -e "\n=== $1 ==="; }
result() { # $1=status(pass|fail|warn) $2=label
  case "$1" in
    pass) echo "[PASS] $2"; PASS=$((PASS+1));;
    fail) echo "[FAIL] $2"; FAIL=$((FAIL+1)); FAILED_STEPS+=("$2");;
    warn) echo "[WARN] $2"; WARN=$((WARN+1));;
  esac
}

jget() { # $1=json string $2=python expression
  echo "$1" | "$PY" -c "import json,sys; d=json.load(sys.stdin); print($2)" 2>/dev/null
}

step "0. Backend health"
HEALTH=$(curl -s --max-time 5 "$BASE_URL/health" 2>/dev/null)
if echo "$HEALTH" | grep -q '"healthy"'; then result pass "backend healthy at $BASE_URL"; else result fail "backend not reachable — run: docker compose up -d"; fi

step "1. Auth: register + login (JWT)"
USER="smoke_$RANDOM"
REGISTER=$(curl -s -X POST "$BASE_URL/auth/register" -H "Content-Type: application/json" -d "{\"user_id\":\"$USER\",\"password\":\"smoke-test-pw\"}")
TOKEN=$(jget "$REGISTER" "d['access_token']")
if [ -n "$TOKEN" ] && [ "$TOKEN" != "None" ]; then result pass "registered $USER, JWT received"; else result fail "register/login failed: $(echo "$REGISTER" | head -c 120)"; fi
AUTH="Authorization: Bearer $TOKEN"

step "2. Create case"
CASE=$(curl -s -X POST "$BASE_URL/cases/" -H "$AUTH" -H "Content-Type: application/json" -d '{"title":"CLI smoke test","description":"backend loop verification"}')
CASE_ID=$(jget "$CASE" "d['id']")
if [ -n "$CASE_ID" ] && [ "$CASE_ID" != "None" ]; then result pass "case created: id=$CASE_ID"; else result fail "case creation failed"; fi

step "3. List cases (ownership scoping)"
CASES=$(curl -s "$BASE_URL/cases/" -H "$AUTH")
COUNT=$(jget "$CASES" "len(d)")
MINE=$(jget "$CASES" "sum(1 for c in d if c['id'] == $CASE_ID)")
if [ "$COUNT" -ge 1 ] && [ "$MINE" -eq 1 ]; then result pass "$COUNT case(s) visible, ours included"; else result fail "case list broken (count=$COUNT, ours=$MINE)"; fi

step "4. Upload evidence (multipart)"
cat > /tmp/smoke_cloudtrail.json << 'JSON'
{"Records": [
  {"eventVersion": "1.08", "eventTime": "2026-12-27T09:00:00Z", "eventName": "ConsoleLogin", "eventSource": "signin.amazonaws.com", "userIdentity": {"type": "IAMUser", "userName": "bob"}, "sourceIPAddress": "192.168.1.100"},
  {"eventVersion": "1.08", "eventTime": "2026-12-27T09:05:00Z", "eventName": "ConsoleLogin", "eventSource": "signin.amazonaws.com", "userIdentity": {"type": "IAMUser", "userName": "bob"}, "sourceIPAddress": "203.0.113.50", "errorMessage": "Failed authentication"},
  {"eventVersion": "1.08", "eventTime": "2026-12-27T09:06:00Z", "eventName": "ConsoleLogin", "eventSource": "signin.amazonaws.com", "userIdentity": {"type": "IAMUser", "userName": "bob"}, "sourceIPAddress": "203.0.113.50"},
  {"eventVersion": "1.08", "eventTime": "2026-12-27T09:10:00Z", "eventName": "AssumeRole", "eventSource": "sts.amazonaws.com", "userIdentity": {"type": "IAMUser", "userName": "bob"}, "sourceIPAddress": "203.0.113.50", "requestParameters": {"roleArn": "arn:aws:iam::123456789:role/Admin"}},
  {"eventVersion": "1.08", "eventTime": "2026-12-27T09:12:00Z", "eventName": "GetObject", "eventSource": "s3.amazonaws.com", "userIdentity": {"type": "AssumedRole", "userName": "bob-admin"}, "sourceIPAddress": "203.0.113.50", "requestParameters": {"bucketName": "sensitive-data"}}
]}
JSON
UPLOAD=$(curl -s -X POST "$BASE_URL/cases/$CASE_ID/evidence" -H "$AUTH" -F "file=@/tmp/smoke_cloudtrail.json")
EVID_ID=$(jget "$UPLOAD" "d['id']")
SHA=$(jget "$UPLOAD" "d['sha256']")
if [ -n "$EVID_ID" ] && [ -n "$SHA" ] && [ "$SHA" != "None" ]; then result pass "evidence id=$EVID_ID stored, SHA-256 recorded"; else result fail "evidence upload failed: $(echo "$UPLOAD" | head -c 120)"; fi

step "5. Evidence list (regression: was a 500)"
LIST=$(curl -s "$BASE_URL/cases/$CASE_ID/evidence" -H "$AUTH")
LIST_OK=$(jget "$LIST" "len(d) >= 1 and d[0].get('sha256') is not None")
if [ "$LIST_OK" = "True" ]; then result pass "evidence list returns with hashes"; else result fail "evidence list broken"; fi

step "6. Normalise (events + entities)"
NORM=$(curl -s -X POST "$BASE_URL/evidence/case/$CASE_ID/evidence/$EVID_ID/normalise" -H "$AUTH")
EVENTS=$(jget "$NORM" "d.get('events_created', 0)")
NSTATUS=$(jget "$NORM" "d.get('status', 'none')")
if [ "$NSTATUS" = "complete" ] && [ "$EVENTS" -ge 1 ]; then result pass "normalised: $EVENTS events ($NSTATUS)"; else result fail "normalisation failed: $(echo "$NORM" | head -c 150)"; fi

step "7. Correlate (deterministic engine)"
CORR=$(curl -s -X POST "$BASE_URL/cases/$CASE_ID/correlate" -H "$AUTH")
CSTATUS=$(jget "$CORR" "d.get('status', 'none')")
CCOUNT=$(jget "$CORR" "d.get('metrics', {}).get('correlation_count', 0)")
if [ "$CSTATUS" = "completed" ]; then result pass "correlation completed: $CCOUNT correlations"; else result fail "correlation failed: $(echo "$CORR" | head -c 150)"; fi

step "8. Schema Mapper (unknown schema → proposal → approve → normalise)"
# The sample includes an "action" field so the proposal resolves BOTH required
# fields (timestamp_field + event_type_field) — mappings missing either are
# now rejected at the approval gate (the executor cannot build events without
# a timestamp and an event type).
cat > /tmp/smoke_unknown.json << 'JSON'
{"sensor_readings": [
  {"reading_id": "R-1", "observed_at": "2026-12-27T10:00:00Z", "sensor": "door-frontend", "action": "opened", "value": "contact"},
  {"reading_id": "R-2", "observed_at": "2026-12-27T10:05:00Z", "sensor": "door-frontend", "action": "closed", "value": "contact"}
]}
JSON
UNK_UPLOAD=$(curl -s -X POST "$BASE_URL/cases/$CASE_ID/evidence" -H "$AUTH" -F "file=@/tmp/smoke_unknown.json")
UNK_ID=$(jget "$UNK_UPLOAD" "d['id']")
UNK_NORM=$(curl -s -X POST "$BASE_URL/evidence/case/$CASE_ID/evidence/$UNK_ID/normalise" -H "$AUTH")
UNK_STATUS=$(jget "$UNK_NORM" "d.get('status', 'none')")
MAPPING_ID=$(jget "$UNK_NORM" "d.get('schema_mapping_id', 0)")
if [ "$UNK_STATUS" = "schema_mapping_required" ] && [ -n "$MAPPING_ID" ] && [ "$MAPPING_ID" != "0" ]; then
  result pass "unknown schema → mapping proposed (id=$MAPPING_ID)"
  APPROVE=$(curl -s -X POST "$BASE_URL/schema-mappings/$MAPPING_ID/approve" -H "$AUTH")
  ASTATUS=$(jget "$APPROVE" "d.get('status', 'none')")
  if [ "$ASTATUS" != "approved" ]; then
    # LLM variance: an invalid proposal is rejected by the approval gate.
    # Re-running normalisation proposes a fresh mapping — retry once.
    UNK_NORM=$(curl -s -X POST "$BASE_URL/evidence/case/$CASE_ID/evidence/$UNK_ID/normalise" -H "$AUTH")
    MAPPING_ID=$(jget "$UNK_NORM" "d.get('schema_mapping_id', 0)")
    APPROVE=$(curl -s -X POST "$BASE_URL/schema-mappings/$MAPPING_ID/approve" -H "$AUTH")
    ASTATUS=$(jget "$APPROVE" "d.get('status', 'none')")
  fi
  if [ "$ASTATUS" = "approved" ]; then
    result pass "mapping approved"
    RENORM=$(curl -s -X POST "$BASE_URL/evidence/case/$CASE_ID/evidence/$UNK_ID/normalise" -H "$AUTH")
    RSTATUS=$(jget "$RENORM" "d.get('status', 'none')")
    REVENTS=$(jget "$RENORM" "d.get('events_created', 0)")
    if [ "$RSTATUS" = "complete" ] && [ "$REVENTS" -ge 1 ]; then result pass "unknown schema normalised deterministically: $REVENTS events"; else result warn "re-normalise after approval: status=$RSTATUS"; fi
  else
    result warn "mapping approval failed: $(echo "$APPROVE" | head -c 120)"
  fi
else
  result fail "unknown schema did not trigger the mapper: status=$UNK_STATUS"
fi

if [ "${SMOKE_SKIP_LLM:-0}" = "1" ]; then
  result warn "SKIP_LLM set — skipping investigation + report + chat (LLM stages)"
else
  step "9. Investigate (full pipeline, LLM stages — takes 2-6 min)"
  INV=$(curl -s --max-time 900 -X POST "$BASE_URL/cases/$CASE_ID/investigate" -H "$AUTH" -H "Content-Type: application/json")
  VPERSIST=$(jget "$INV" "len(d.get('persisted_finding_ids', []))")
  VVERIFIED=$(jget "$INV" "len(d.get('verified_findings', []))")
  LLMRUNS=$(jget "$INV" "sum(1 for r in d.get('agent_runs', []) if r.get('llm_interpreted'))")
  if [ "$VPERSIST" -ge 1 ]; then
    result pass "investigation persisted $VPERSIST findings ($VVERIFIED verified, $LLMRUNS LLM-interpreted stages)"
  else
    AGERR=$(jget "$INV" "next((r.get('error') for r in d.get('agent_runs', []) if r.get('error')), 'unknown')")
    result fail "investigation failed: $AGERR"
  fi

  step "10. Findings route (GET /cases/{id}/findings)"
  FINDINGS=$(curl -s "$BASE_URL/cases/$CASE_ID/findings" -H "$AUTH")
  FTOTAL=$(jget "$FINDINGS" "d.get('total', 0)")
  if [ "$FTOTAL" -ge 1 ]; then result pass "findings route returns $FTOTAL findings"; else result fail "findings route empty"; fi

  step "11. Report (verdicts + citations)"
  REPORT=$(curl -s "$BASE_URL/cases/$CASE_ID/report" -H "$AUTH")
  RSUM=$(jget "$REPORT" "d['executive_summary']['summary'][:80]")
  RTOTAL=$(jget "$REPORT" "d['executive_summary']['statistics']['total_findings']")
  if [ -n "$RSUM" ] && [ "$RTOTAL" -ge 1 ]; then result pass "report: $RTOTAL findings — $RSUM"; else result fail "report broken"; fi

  step "12. Chat: JSON body + LLM"
  CHAT1=$(curl -s -X POST "$BASE_URL/chat/case/$CASE_ID/message" -H "$AUTH" -H "Content-Type: application/json" -d '{"message":"Summarise what the investigation found. Cite evidence IDs."}')
  CREPLY=$(jget "$CHAT1" "d.get('response', '')[:100]")
  CLLM=$(jget "$CHAT1" "d.get('llm', False)")
  if [ -n "$CREPLY" ]; then result pass "chat replied (llm=$CLLM): $CREPLY"; else result fail "chat did not reply"; fi

  step "13. Chat memory: name remembered across turns"
  CHAT2=$(curl -s -X POST "$BASE_URL/chat/case/$CASE_ID/message" -H "$AUTH" -H "Content-Type: application/json" -d '{"message":"My name is SmokeTester. Remember it."}')
  CHAT3=$(curl -s -X POST "$BASE_URL/chat/case/$CASE_ID/message" -H "$AUTH" -H "Content-Type: application/json" -d '{"message":"What is my name?"}')
  MEMORY=$(jget "$CHAT3" "d.get('response', '')")
  if echo "$MEMORY" | grep -qi "SmokeTester"; then result pass "chat remembered the name across turns"; else result warn "name not recalled (check LLM variance): $(echo "$MEMORY" | head -c 100)"; fi
fi

if [ "${SMOKE_RESTART_TEST:-0}" = "1" ]; then
  step "14. Durable memory across a backend RESTART (needs docker)"
  CHAT_R1=$(curl -s -X POST "$BASE_URL/chat/case/$CASE_ID/message" -H "$AUTH" -H "Content-Type: application/json" -d '{"message":"The secret phrase is PAPERCLIP-7. Remember it."}')
  docker compose restart app > /dev/null 2>&1
  sleep 10
  HEALTH2=$(curl -s --max-time 10 "$BASE_URL/health" 2>/dev/null | grep -c healthy)
  if [ "$HEALTH2" -ge 1 ]; then
    CHAT_R2=$(curl -s -X POST "$BASE_URL/chat/case/$CASE_ID/message" -H "$AUTH" -H "Content-Type: application/json" -d '{"message":"What is the secret phrase?"}')
    REPLY_R=$(jget "$CHAT_R2" "d.get('response', '')")
    if echo "$REPLY_R" | grep -q "PAPERCLIP-7"; then result pass "memory survived the restart (phrase recalled)"; else result warn "phrase not recalled after restart: $(echo "$REPLY_R" | head -c 120)"; fi
  else
    result fail "backend did not come back after restart"
  fi
fi

echo -e "\n════════════════════════════════════"
echo "SMOKE RESULT: $PASS passed, $WARN warnings, $FAIL failed"
if [ "$FAIL" -gt 0 ]; then
  printf 'Failed steps:\n'
  for f in "${FAILED_STEPS[@]}"; do echo "  - $f"; done
  exit 1
fi
echo "Backend loop verified end to end."
