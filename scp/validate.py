#!/usr/bin/env python3
"""Offline structural lint for the scp/ policy pack (stdlib only).
Not a substitute for IAM Access Analyzer validate-policy or a real Organizations attach.
Rules: https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps_syntax.html
       https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps_syntax.html
"""
import json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA = HERE.parent / "policy" / "data"
LIMITS = {"scp": 5120, "rcp": 5120, "template": 6144}  # IAM managed policy: 6,144 non-whitespace
FILES = {
    "ou-service-clearlist.scp.json": "scp",
    "region-deny.scp.json": "scp",
    "guardrail-protection.scp.json": "scp",
    "org-confused-deputy.rcp.json": "rcp",
    "permission-boundary.template.json": "template",
}
ACTION_RE = re.compile(r"^([a-z0-9-]+|\*):[A-Za-z0-9*?]+$|^\*$")
# terraform type prefix -> IAM namespace (for the clearlist cross-check)
TF_NS = {"s3": "s3", "iam": "iam", "kms": "kms", "db": "rds", "vpc": "ec2", "subnet": "ec2",
         "security": "ec2", "instance": "ec2", "ebs": "ec2", "lambda": "lambda",
         "cloudwatch": "logs", "ecr": "ecr", "secretsmanager": "secretsmanager", "route53": "route53"}
MATRIX_NS = {"s3", "ec2", "rds", "iam", "lambda", "kms", "ecr", "cloudfront", "dynamodb",
             "secretsmanager", "cloudtrail"}  # docs/lockdown-baseline-matrix.md headings

def aslist(x): return x if isinstance(x, list) else [x]

def check(path, kind, errs, warns):
    raw = path.read_text()
    doc = json.loads(raw)
    size = len(re.sub(r'("(?:[^"\\]|\\.)*")|\s+', lambda m: m.group(1) or "", raw))
    if size > LIMITS[kind]: errs.append(f"size {size} > {LIMITS[kind]}")
    if doc.get("Version") != "2012-10-17": errs.append("Version must be 2012-10-17")
    stmts = doc.get("Statement")
    if not isinstance(stmts, list) or not stmts: errs.append("Statement must be a non-empty list"); return size, doc
    sids = set()
    for i, s in enumerate(stmts):
        sid = s.get("Sid", "")
        if not re.fullmatch(r"[A-Za-z0-9]+", sid): errs.append(f"stmt {i}: missing/invalid Sid")
        if sid in sids: errs.append(f"duplicate Sid {sid}")
        sids.add(sid)
        if s.get("Effect") not in ("Allow", "Deny"): errs.append(f"{sid}: bad Effect")
        if ("Action" in s) == ("NotAction" in s): errs.append(f"{sid}: need exactly one of Action/NotAction")
        if "Resource" not in s and "NotResource" not in s: errs.append(f"{sid}: Resource required")
        if kind == "scp":
            for k in ("Principal", "NotPrincipal"):
                if k in s: errs.append(f"{sid}: {k} not allowed in SCP")
            if s.get("Effect") == "Allow" and ("NotAction" in s or "Condition" in s):
                errs.append(f"{sid}: SCP Allow cannot use NotAction/Condition")
        if kind == "rcp":
            if s.get("Effect") != "Deny": errs.append(f"{sid}: RCP statements here must be Deny")
            if s.get("Principal") != "*": errs.append(f"{sid}: RCP Principal must be '*'")
            if s.get("Resource") != "*": errs.append(f"{sid}: RCP Resource must be '*'")
        if kind == "template":
            if "Principal" in s: errs.append(f"{sid}: Principal not allowed in identity policy")
            if s.get("Effect") == "Allow":
                for a in aslist(s["Action"]):
                    if "*" in a: errs.append(f"{sid}: wildcard action {a} in boundary Allow")
        for a in aslist(s.get("Action", s.get("NotAction", []))):
            if not ACTION_RE.match(a): errs.append(f"{sid}: malformed action {a!r}")
    return size, doc

def cross_checks(docs, errs, warns):
    regions = json.load(open(DATA / "allowed_regions.json"))["allowed_regions"]
    rtypes = json.load(open(DATA / "allowed_resource_types.json"))["allowed_resource_types"]
    # regions must equal the single source of truth
    for name in ("region-deny.scp.json", "permission-boundary.template.json"):
        for s in docs[name]["Statement"]:
            for op in s.get("Condition", {}).values():
                if "aws:RequestedRegion" in op and sorted(aslist(op["aws:RequestedRegion"])) != sorted(regions):
                    errs.append(f"{name}:{s['Sid']}: regions differ from policy/data/allowed_regions.json")
    # clearlist must cover every namespace derived from allowed_resource_types + matrix
    derived = {TF_NS[t.split("_")[1]] for t in rtypes} | MATRIX_NS
    listed = {a.split(":")[0] for a in aslist(docs["ou-service-clearlist.scp.json"]["Statement"][0]["Action"])}
    if derived - listed: errs.append(f"clearlist missing namespaces {sorted(derived - listed)}")
    extra = sorted(listed - derived)
    warns.append(f"clearlist extras beyond data/matrix (intentional plumbing): {extra}")
    for name, d in docs.items():
        if "111122223333" in json.dumps(d) or "o-exampleorgid" in json.dumps(d):
            warns.append(f"{name}: contains placeholder (111122223333 / o-exampleorgid) - replace before attach")

def main():
    errs_all, docs = 0, {}
    for fn, kind in FILES.items():
        errs, warns = [], []
        p = HERE / fn
        try:
            size, doc = check(p, kind, errs, warns); docs[fn] = doc
        except Exception as e:
            size = -1; errs.append(f"unreadable/invalid JSON: {e}")
        print(f"{'FAIL' if errs else 'PASS'}  {fn}  kind={kind} chars(no-ws)={size}/{LIMITS[kind]} stmts={len(docs.get(fn, {}).get('Statement', []))}")
        for e in errs: print("   ERROR:", e)
        errs_all += len(errs)
    if len(docs) == len(FILES):
        errs, warns = [], []
        cross_checks(docs, errs, warns)
        for e in errs: print("   CROSS ERROR:", e)
        for w in warns: print("   WARN:", w)
        errs_all += len(errs)
    print("RESULT:", "FAIL" if errs_all else "PASS", f"({errs_all} errors)")
    return 1 if errs_all else 0

if __name__ == "__main__":
    sys.exit(main())
