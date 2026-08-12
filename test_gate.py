from fastapi.testclient import TestClient
from main import app

c = TestClient(app)

safe = {
    "target": "preview",
    "event": "pull_request",
    "ref": "refs/heads/feature-x",
    "workflow": {
        "trigger": "pull_request",
        "permissions": {"contents": "read", "packages": "write", "id-token": "none"},
        "testsPassed": True, "matrixComplete": True, "failFast": False,
        "actions": [{"owner": "actions", "name": "checkout", "ref": "v4"}]
    },
    "image": {
        "multiStage": True, "runsAsRoot": False, "secretMode": "buildkit",
        "criticalVulnerabilities": 0, "digestPinned": True
    }
}
r = c.post("/release-gate", json=safe)
data = r.json()
assert data["decision"] == "promote", data
assert data["violations"] == [], data

unsafe = dict(safe)
unsafe["workflow"] = dict(safe["workflow"])
unsafe["workflow"]["trigger"] = "pull_request_target"
r = c.post("/release-gate", json=unsafe)
data = r.json()
assert data["decision"] == "block", data
assert "UNSAFE_PR_TRIGGER" in data["violations"], data

prod_bad = dict(safe)
prod_bad["target"] = "production"
prod_bad["event"] = "push"
prod_bad["ref"] = "refs/heads/main"
r = c.post("/release-gate", json=prod_bad)
data = r.json()
assert data["decision"] == "block", data
assert "APPROVAL_REQUIRED" in data["violations"], data

print("release-gate self-test passed")
