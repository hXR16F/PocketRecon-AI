import platform
import subprocess


def ping_target(target: str, count: int = 1) -> dict:
    param = "-n" if platform.system().lower() == "windows" else "-c"

    try:
        count = max(1, min(int(count), 10))
    except (TypeError, ValueError):
        count = 1

    try:
        result = subprocess.run(
            ["ping", param, str(count), target],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15
        )

        stdout = (result.stdout or "").strip()
        stderr = (result.stderr or "").strip()

        if result.returncode == 0:
            output = stdout
        else:
            output = stdout or stderr or f"ping exited with code {result.returncode}"

        return {
            "target": target,
            "count": count,
            "return_code": result.returncode,
            "output": output,
            "stderr": stderr,
        }

    except Exception as e:
        return {"error": str(e), "target": target}
