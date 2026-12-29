import subprocess
from pathlib import Path

# Linux ELF helper baked into the Dockerfile image. Windows and macOS builds are not shipped.
_DER2ASCII = Path(__file__).resolve().with_name("der2ascii")


def der2ascii(binary_der):
    if not _DER2ASCII.is_file():
        raise FileNotFoundError(
            f"Linux der2ascii binary not found at {_DER2ASCII}. "
            "This fork runs only in the Dockerfile image."
        )
    completed_process = subprocess.run(
        [str(_DER2ASCII)],
        input=binary_der,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if completed_process.returncode != 0:
        detail = completed_process.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(
            f"der2ascii exited {completed_process.returncode}"
            + (f": {detail}" if detail else "")
        )
    return completed_process.stdout.decode("utf-8")
