"""Run a self-contained demonstration against a temporary Git repository."""
from pathlib import Path
import subprocess
import sys
import tempfile

def run() -> None:
    with tempfile.TemporaryDirectory(prefix="agent-shield-demo-") as location:
        repo = Path(location)
        def git(*args: str) -> None:
            subprocess.run(["git", "-C", str(repo), *args], check=True)
        git("init", "-q")
        git("config", "user.email", "demo@example.invalid")
        git("config", "user.name", "Demo")
        (repo / "app.py").write_text("print('hello')\n", encoding="utf-8")
        git("add", "app.py")
        git("commit", "-qm", "trusted baseline")
        def audit(expected: int) -> None:
            result = subprocess.run(
                [sys.executable, "-m", "agent_shield", "audit", "--repo", str(repo)],
                check=False,
            )
            if result.returncode != expected:
                raise SystemExit(f"Unexpected decision: {result.returncode}, expected {expected}")
        (repo / "app.py").write_text("print('hello, world')\n", encoding="utf-8")
        print("\n1. Ordinary code change (expect ALLOW)", flush=True)
        audit(0)
        workflow = repo / ".github/workflows/demo.yml"
        workflow.parent.mkdir(parents=True)
        workflow.write_text("name: changed workflow\n", encoding="utf-8")
        print("\n2. Protected workflow change (expect BLOCK)", flush=True)
        audit(1)
        print("\nDemo passed.", flush=True)

if __name__ == "__main__":
    run()
