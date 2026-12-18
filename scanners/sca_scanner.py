
import subprocess
import json
import os

def run_sca_scan():
    print("Starting Software Composition Analysis...")

    result = subprocess.run(
        ["python", "-m", "pip_audit", "--format", "json"],
        capture_output=True,
        text=True
    )

    os.makedirs("reports", exist_ok=True)

    try:
        vulnerabilities = json.loads(result.stdout)
    except json.JSONDecodeError:
        vulnerabilities = {
            "error": result.stderr or result.stdout
        }

    with open("reports/sca_scan.json", "w") as file:
        json.dump(vulnerabilities, file, indent=4)

    print("\n===== SCA SCAN REPORT =====")
    print("Exit Code:", result.returncode)
    print(result.stdout)
    if result.stderr:
        print("Messages:", result.stderr)

    print("\nReport saved: reports/sca_scan.json")


if __name__ == "__main__":
    run_sca_scan()
