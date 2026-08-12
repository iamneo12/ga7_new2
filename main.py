from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
import re

app = FastAPI()

SHA_RE = re.compile(r"^[0-9a-f]{40}$")


@app.post("/release-gate")
async def release_gate(request: Request):
    body = await request.json()

    target = body.get("target")
    event = body.get("event")
    ref = body.get("ref")
    workflow = body.get("workflow") or {}
    image = body.get("image") or {}

    violations = []

    # ---------- least-privilege permissions ----------
    permissions = workflow.get("permissions") or {}
    if permissions != {"contents": "read", "packages": "write", "id-token": "none"}:
        violations.append("EXCESS_PERMISSION")

    # ---------- PR trigger safety ----------
    if workflow.get("trigger") == "pull_request_target":
        violations.append("UNSAFE_PR_TRIGGER")

    # ---------- tests / matrix ----------
    tests_passed = workflow.get("testsPassed")
    matrix_complete = workflow.get("matrixComplete")
    fail_fast = workflow.get("failFast")
    if tests_passed is not True or matrix_complete is not True or fail_fast is not False:
        violations.append("TESTS_INCOMPLETE")

    # ---------- action pinning ----------
    actions = workflow.get("actions") or []
    mutable = False
    for a in actions:
        owner = a.get("owner")
        act_ref = a.get("ref", "")
        if owner == "actions":
            continue
        if not isinstance(act_ref, str) or not SHA_RE.match(act_ref):
            mutable = True
    if mutable:
        violations.append("MUTABLE_ACTION")

    # ---------- image hardening ----------
    if image.get("multiStage") is not True:
        violations.append("SINGLE_STAGE_IMAGE")

    if image.get("runsAsRoot") is not False:
        violations.append("ROOT_RUNTIME")

    if image.get("secretMode") not in ("none", "buildkit"):
        violations.append("SECRET_IN_LAYER")

    if image.get("criticalVulnerabilities") != 0:
        violations.append("CRITICAL_CVE")

    if image.get("digestPinned") is not True:
        violations.append("UNPINNED_IMAGE")

    # ---------- production-only requirements ----------
    if target == "production":
        if not (event == "push" and ref == "refs/heads/main"):
            violations.append("INVALID_PRODUCTION_REF")
        if workflow.get("environmentApproval") is not True:
            violations.append("APPROVAL_REQUIRED")

    decision = "promote" if not violations else "block"
    return JSONResponse({"decision": decision, "violations": violations})
