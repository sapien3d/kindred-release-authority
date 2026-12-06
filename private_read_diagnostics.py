"""Safe bounded diagnostics for private GitHub reads.

Never print raw stderr, response bodies, credentials or command arguments.
Only known HTTP status codes and a fixed operation label are exposed.
"""
import re
import subprocess

class PrivateReadError(RuntimeError):
    pass

def checked_read(args, *, stage, text=False):
    if stage not in ("owner-record","publisher-gate"):
        raise ValueError("Invalid diagnostic stage")
    try:
        result=subprocess.run(args,capture_output=True,check=True,timeout=30,text=text)
    except subprocess.CalledProcessError as error:
        raw=error.stderr or ""
        if isinstance(raw,bytes):
            raw=raw.decode("utf-8",errors="replace")
        match=re.search(r"\bHTTP (401|403|404|422|429|500|502|503|504)\b",raw)
        suffix="HTTP "+match.group(1) if match else "command failed"
        raise PrivateReadError(stage+": "+suffix) from None
    except (OSError,subprocess.TimeoutExpired):
        raise PrivateReadError(stage+": command unavailable or timed out") from None
    return result.stdout
