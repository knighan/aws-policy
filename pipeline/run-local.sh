#!/usr/bin/env bash
# Runs the policy gate locally. Uses terraform+conftest when installed, else
# falls back to the hand-built sample-stack/plan.json and `opa eval`.
set -uo pipefail
cd "$(dirname "$0")"
POL=../policy
OPA="${OPA:-$(command -v opa || echo "$HOME/.kiro/crew/bin/opa")}"
PLAN=sample-stack/plan.json
MODE=opa-eval-handbuilt-plan

if command -v terraform >/dev/null; then
  (cd sample-stack && terraform init -backend=false -input=false >/dev/null \
    && terraform plan -input=false -out=tfplan >/dev/null \
    && terraform show -json tfplan > plan.real.json) && PLAN=sample-stack/plan.real.json && MODE=real-terraform-plan
fi
echo "mode: $MODE  plan: $PLAN"

if command -v conftest >/dev/null; then
  # conftest needs plain rego + data; data/*.json is namespaced via --data
  conftest test "$PLAN" --policy "$POL" --data "$POL/data" --namespace terraform.security
  exit $?
fi

ARGS=(); for f in $POL/*.rego $POL/data/*.json; do ARGS+=(-d "$f"); done
out=$("$OPA" eval -f json "${ARGS[@]}" -i "$PLAN" 'data.terraform.security.deny') || exit 2
echo "$out" | python3 -c 'import sys,json
r=json.load(sys.stdin)["result"][0]["expressions"][0]["value"]
[print("DENY:",m) for m in sorted(r)]
print(f"{len(r)} deny message(s)")
sys.exit(1 if r else 0)'
rc=$?
[ $rc -eq 1 ] && echo "GATE FAILED"
exit $rc
