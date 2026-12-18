
import re
import os
import json

# Secret detection patterns
PATTERNS = {
    "Possible API Key": r'(?i)(api[_-]?key)\s*[:=]\s*["\'][^"\']{8,}["\']',
    "Possible Password": r'(?i)(password|passwd)\s*[:=]\s*["\'][^"\']+["\']',
    "GitHub Token": r'gh[pousr]_[A-Za-z0-9_]{20,}',
    "AWS Access Key": r'AKIA[0-9A-Z]{16}',
    "Private Key": r'-----BEGIN (RSA |EC )?PRIVATE KEY-----'
}

SKIP_DIRS = {
    ".git", ".venv", "venv", "__pycache__",
    "node_modules"
}

def scan_file(file_path):
    findings = []

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as file:
            content = file.read()

        for secret_type, pattern in PATTERNS.items():
            matches = re.finditer(pattern, content)

            for match in matches:
                line = content[:match.start()].count("\n") + 1

                findings.append({
                    "File": file_path,
                    "Type": secret_type,
                    "Line": line,
                    "Severity": "High"
                })

    except (OSError, UnicodeError):
        pass

    return findings


def scan_directory(directory):
    results = []

    for root, dirs, files in os.walk(directory):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]

        for filename in files:
            if filename.endswith((".py", ".js", ".txt", ".json", ".env", ".yml", ".yaml")):
                path = os.path.join(root, filename)
                results.extend(scan_file(path))

    return results


if __name__ == "__main__":
    target = "."

    findings = scan_directory(target)

    print("\n===== SECRET SCANNER REPORT =====")

    if findings:
        print("Potential secrets detected!")

        for item in findings:
            print(item)

    else:
        print("No matching secrets detected.")

    with open("reports/secret_scan.json", "w") as report:
        json.dump(findings, report, indent=4)

    print("\nReport saved successfully!")
