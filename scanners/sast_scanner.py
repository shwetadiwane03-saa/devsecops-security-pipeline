
import ast
import os
import json

def scan_python_file(file_path):
    findings = []

    try:
        with open(file_path, "r", encoding="utf-8") as file:
            source = file.read()

        tree = ast.parse(source)

        for node in ast.walk(tree):

            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    if node.func.id == "eval":
                        findings.append({
                            "File": file_path,
                            "Issue": "Use of eval()",
                            "Line": node.lineno,
                            "Severity": "High"
                        })

                    if node.func.id == "exec":
                        findings.append({
                            "File": file_path,
                            "Issue": "Use of exec()",
                            "Line": node.lineno,
                            "Severity": "High"
                        })

            if isinstance(node, ast.FunctionDef):
                if node.name == "debug":
                    findings.append({
                        "File": file_path,
                        "Issue": "Debug function found",
                        "Line": node.lineno,
                        "Severity": "Low"
                    })

    except (OSError, SyntaxError):
        pass

    return findings


def scan_directory(directory):
    results = []

    for root, dirs, files in os.walk(directory):
        dirs[:] = [
            d for d in dirs
            if d not in {".git", "__pycache__", ".venv", "venv"}
        ]

        for filename in files:
            if filename.endswith(".py"):
                path = os.path.join(root, filename)
                results.extend(scan_python_file(path))

    return results


if __name__ == "__main__":
    findings = scan_directory("app")

    os.makedirs("reports", exist_ok=True)

    with open("reports/sast_scan.json", "w") as file:
        json.dump(findings, file, indent=4)

    print("===== SAST SCAN REPORT =====")
    print("Total issues found:", len(findings))

    for finding in findings:
        print(finding)

    print("Report saved in reports/sast_scan.json")
