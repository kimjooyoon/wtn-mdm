import subprocess
from pathlib import Path
model = Path(__file__).with_name("policy.smt2")
result = subprocess.run(["z3", "-T:10", model], text=True, capture_output=True, check=True)
print(result.stdout)
answers = [s for s in result.stdout.splitlines() if s in {"sat", "unsat", "unknown", "timeout"}]
if answers != ["unsat"] * 8 + ["sat"] * 4 + ["unsat", "sat"] * 2:
    raise SystemExit("unexpected model result")
