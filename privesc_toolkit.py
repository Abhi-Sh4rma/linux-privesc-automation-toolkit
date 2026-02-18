#!/usr/bin/env python3

import subprocess
import platform
import os

def run_cmd(command):
    try:
        return subprocess.check_output(command, shell=True, text=True).strip()
    except:
        return "N/A"

def collect_system_info():
    info = {}
    info["Current User"] = run_cmd("whoami")
    info["User ID"] = run_cmd("id")
    info["Groups"] = run_cmd("groups")
    info["Kernel Version"] = run_cmd("uname -a")
    info["OS Release"] = run_cmd("cat /etc/os-release")
    info["Architecture"] = platform.machine()
    info["Hostname"] = run_cmd("hostname")
    return info
def scan_suid_binaries():
    print("\n========== SUID / SGID BINARY SCAN ==========\n")
    try:
        process = subprocess.Popen(
            ["find", "/", "-perm", "-4000", "-type", "f"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True
        )

        high_risk = ["bash", "find", "vim", "perl", "python", "awk", "nmap", "less", "more"]

        for line in process.stdout:
            binary = line.strip()
            print(binary)

            for risk in high_risk:
                if binary.endswith("/" + risk):
                    print(f"  [!] High-risk SUID binary detected: {risk}")

    except Exception as e:
        print("Error during SUID scan:", e)
def scan_weak_permissions():
    print("\n========== WEAK FILE PERMISSIONS ==========\n")
    try:
        process = subprocess.Popen(
            ["find", "/", "-type", "f", "-perm", "-0002"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True
        )

        ignore_paths = ["/proc", "/sys", "/dev"]
        high_risk_locations = ["/etc", "/usr", "/bin", "/sbin", "/opt", "/var"]

        for line in process.stdout:
            file_path = line.strip()

            if any(file_path.startswith(path) for path in ignore_paths):
                continue

            print(file_path)

            for risk in high_risk_locations:
                if file_path.startswith(risk):
                    print("  [!] High-risk writable file location detected")

    except Exception as e:
        print("Error during permission scan:", e)
def scan_cron_jobs():
    print("\n========== CRON JOB VULNERABILITY SCAN ==========\n")

    cron_dirs = [
        "/etc/cron.hourly",
        "/etc/cron.daily",
        "/etc/cron.weekly",
        "/etc/cron.monthly"
    ]

    for cron_dir in cron_dirs:
        print(f"\n[+] Checking {cron_dir}")
        if not os.path.isdir(cron_dir):
            print("  Directory not found")
            continue

        try:
            for script in os.listdir(cron_dir):
                script_path = os.path.join(cron_dir, script)

                if os.path.isfile(script_path):
                    print(f"  Script: {script_path}")

                    if os.access(script_path, os.W_OK):
                        print("    [!] WARNING: Script is writable by current user")

        except Exception as e:
            print("  Error accessing directory:", e)

def scan_sudo_permissions():
    print("\n========== SUDO MISCONFIGURATION SCAN ==========\n")
    try:
        output = subprocess.check_output(
            ["sudo", "-l"],
            stderr=subprocess.DEVNULL,
            text=True
        )

        print(output)

        if "NOPASSWD" in output:
            print("[!] WARNING: NOPASSWD sudo rule detected")

        if "(ALL : ALL) ALL" in output or "(ALL) ALL" in output:
            print("[!] WARNING: Full sudo access detected")

        risky_bins = ["vim", "nano", "less", "more", "find", "awk", "perl", "python", "bash"]
        for bin in risky_bins:
            if bin in output:
                print(f"[!] Potential GTFOBins sudo vector: {bin}")

    except Exception as e:
        print("Error checking sudo permissions:", e)
def display_info(info):
    print("\n========== SYSTEM INFORMATION ==========\n")
    for key, value in info.items():
        print(f"[+] {key}:\n{value}\n")
def scan_kernel_version():
    print("\n========== KERNEL VERSION ANALYSIS ==========\n")
    try:
        kernel = subprocess.check_output(["uname", "-r"], text=True).strip()
        print(f"[+] Detected Kernel Version: {kernel}")

        if any(old in kernel for old in ["3.", "4.", "5.0", "5.1", "5.2"]):
            print("[!] WARNING: Kernel version may be outdated and vulnerable")
        else:
            print("[+] Kernel version appears up to date")

        print("[*] Recommendation: Regular kernel patching and CVE monitoring")

    except Exception as e:
        print("Error detecting kernel version:", e)
def scan_misconfigured_services():
    print("\n========== MISCONFIGURED SYSTEMD SERVICES SCAN ==========\n")

    service_dirs = [
        "/etc/systemd/system",
        "/lib/systemd/system"
    ]

    for service_dir in service_dirs:
        if not os.path.isdir(service_dir):
            continue

        print(f"\n[+] Scanning {service_dir}")

        for service in os.listdir(service_dir):
            if not service.endswith(".service"):
                continue

            service_path = os.path.join(service_dir, service)
            print(f"\nService: {service_path}")

            try:
                with open(service_path, "r", errors="ignore") as f:
                    content = f.read()

                # Check if service runs as root (default if User not specified)
                if "User=" not in content:
                    print("  [*] Runs as root (default behavior)")

                # Extract ExecStart
                for line in content.splitlines():
                    if line.startswith("ExecStart"):
                        exec_cmd = line.split("=", 1)[1]
                        print(f"  ExecStart: {exec_cmd}")

                        binary = exec_cmd.split()[0]
                        if os.path.exists(binary) and os.access(binary, os.W_OK):
                            print("  [!] WARNING: Executable is writable by current user")

                # Check insecure PATH
                if "PATH=" in content:
                    print("  [!] WARNING: Custom PATH detected in service file")

            except Exception as e:
                print("  Error reading service file:", e)
def main():
    system_info = collect_system_info()
    display_info(system_info)
    scan_suid_binaries()
    scan_weak_permissions()
    scan_cron_jobs()
    scan_sudo_permissions()
    scan_kernel_version()
    scan_misconfigured_services()


if __name__ == "__main__":
    main()
