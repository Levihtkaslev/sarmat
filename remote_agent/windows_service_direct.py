import argparse
import os
import subprocess
import sys
import ctypes

from target_agent import SarmatTargetAgent, DEFAULT_API_URL


SERVICE_NAME = "SarmatTargetAgent"


def is_administrator():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_elevated(arguments):
    exe_path = sys.executable if getattr(sys, "frozen", False) else os.path.abspath(sys.argv[0])
    parameters = subprocess.list2cmdline(arguments)
    result = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe_path, parameters, None, 1)
    if result <= 32:
        raise PermissionError("Administrator elevation was cancelled or failed.")


def run_service(tenant_id, server):
    SarmatTargetAgent(server, tenant_id, "").run()


def install_service(exe_path, tenant_id, server):
    exe_path = os.path.abspath(exe_path)
    task_command = f'"{exe_path}" --run --tenant-id "{tenant_id}" --server "{server}"'

    subprocess.run(
        ["schtasks.exe", "/Delete", "/TN", SERVICE_NAME, "/F"],
        capture_output=True,
        text=True,
    )

    result = subprocess.run(
        [
            "schtasks.exe", "/Create", "/TN", SERVICE_NAME,
            "/TR", task_command,
            "/SC", "ONSTART",
            "/RU", "SYSTEM",
            "/RL", "HIGHEST",
            "/F",
        ],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stdout + result.stderr)

    result = subprocess.run(
        ["schtasks.exe", "/Run", "/TN", SERVICE_NAME],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stdout + result.stderr)


def uninstall_service():
    result = subprocess.run(
        ["schtasks.exe", "/Delete", "/TN", SERVICE_NAME, "/F"],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0 and "cannot find" not in (result.stdout + result.stderr).lower():
        raise RuntimeError(result.stdout + result.stderr)


def main():
    parser = argparse.ArgumentParser(description="Sarmat target agent")
    parser.add_argument("--install", action="store_true")
    parser.add_argument("--uninstall", action="store_true")
    parser.add_argument("--tenant-id", default="")
    parser.add_argument("--server", default="")
    parser.add_argument("--run", action="store_true")
    args = parser.parse_args()

    if args.uninstall:
        if not is_administrator():
            relaunch_elevated(["--uninstall"])
            return
        uninstall_service()
        print("SarmatTargetAgent service removed.")
        return

    if args.install:
        if not args.tenant_id or not args.server:
            raise SystemExit("--tenant-id and --server are required with --install")
        if not is_administrator():
            relaunch_elevated(["--install", "--tenant-id", args.tenant_id, "--server", args.server])
            return
        install_service(sys.executable if getattr(sys, "frozen", False) else os.path.abspath(sys.argv[0]), args.tenant_id, args.server)
        print("SarmatTargetAgent service installed and started.")
        return

    if args.run:
        if not args.tenant_id or not args.server:
            raise SystemExit("--tenant-id and --server are required with --run")
        run_service(args.tenant_id, args.server)
        return

    print("Use --install, --uninstall or --run.")


if __name__ == "__main__":
    main()
