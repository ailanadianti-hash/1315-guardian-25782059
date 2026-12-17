import csv
import os
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import yaml
from netmiko import ConnectHandler


# 1. Konstanta & loader konfigurasi/inventory (struktur Part 1)
DESIRED_FILE = "desired_state.yaml"
INVENTORY_FILE = "inventory.yaml"
PLAYBOOK = "deploy_golden.yaml"


def load_desired_state(path=DESIRED_FILE):
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def load_devices(path=INVENTORY_FILE):
    with open(path, "r", encoding="utf-8") as f:
        inv = yaml.safe_load(f)


    all_vars = inv.get("all", {}).get("vars", {})
    children = inv.get("all", {}).get("children", {})
    devices = []


    for group_name, group_data in (children or {}).items():
        role = "router" if group_name == "routers" else "switch"
        hosts = (group_data or {}).get("hosts", {})
        for dev_name, dev_vars in (hosts or {}).items():
            merged = {**all_vars, **(dev_vars or {})}
            devices.append({
                "name": dev_name,
                "role": role,
                "netmiko": {
                    "device_type": "cisco_ios",
                    "host": merged["ansible_host"],
                    "username": merged["ansible_user"],
                    "password": merged["ansible_password"],
                    "secret": merged.get("ansible_become_password", merged["ansible_password"]),
                    "fast_cli": False,
                },
            })
    return devices


# 2. Fungsi cek GS-01 s.d. GS-04 (struktur Part 1)
def check_hostname(conn, dev_name, policy):
    expected = f"{dev_name}-{policy['npm_xyz']}"
    prompt = conn.find_prompt().strip()
    actual = prompt.rstrip("#>")
    status = "COMPLIANT" if actual == expected else "DRIFT"
    return ("GS-01", "hostname", expected, actual, status)


def check_syslog(conn, policy):
    syslog_ip = str(policy["syslog_server"])
    expected = f"logging host {syslog_ip}"
    out = conn.send_command("show running-config | include ^logging host")
    lines = [line.strip() for line in out.splitlines() if line.strip()]
    if any(expected in line for line in lines):
        actual = "present"
        status = "COMPLIANT"
    else:
        actual = "missing"
        status = "DRIFT"
    return ("GS-02", "syslog", expected, actual, status)


def check_loopback(conn, policy):
    lb = policy["router_policy"]["loopback"]
    lb_name = lb["name"]
    expected = f"up + {lb['ip']}/32 + {lb['description']}"
    out = conn.send_command(f"show running-config interface {lb_name}")
    status_out = conn.send_command(f"show ip interface brief {lb_name}")

    if "Invalid input" in out or not out.strip():
        return ("GS-03", lb_name, expected, "missing", "DRIFT")

    is_admin_down = "administratively down" in status_out.lower() or "shutdown" in out.lower()
    has_ip = f"ip address {lb['ip']} {lb['mask']}" in out
    has_desc = f"description {lb['description']}" in out

    if not is_admin_down and has_ip and has_desc:
        return ("GS-03", lb_name, expected, "OK", "COMPLIANT")

    reasons = []
    if is_admin_down:
        reasons.append("shutdown")
    if not has_ip:
        reasons.append("wrong/missing IP")
    if not has_desc:
        desc_match = re.search(r"description\s+(.+)", out)
        reasons.append(f"desc={desc_match.group(1).strip()}" if desc_match else "missing description")
    return ("GS-03", lb_name, expected, ", ".join(reasons), "DRIFT")


def check_vlan(conn, policy):
    vlan_cfg = policy["switch_policy"]["critical_vlan"]
    vlan_id = str(vlan_cfg["id"])
    expected_name = vlan_cfg["name"]
    out = conn.send_command(f"show vlan id {vlan_id}")

    if "not found" in out.lower() or "Invalid input" in out:
        return ("GS-04", f"VLAN {vlan_id}", expected_name, "missing", "DRIFT")

    for line in out.splitlines():
        parts = line.split()
        if parts and parts[0] == vlan_id:
            actual_name = parts[1] if len(parts) > 1 else ""
            if actual_name == expected_name:
                return ("GS-04", f"VLAN {vlan_id}", expected_name, actual_name, "COMPLIANT")
            return ("GS-04", f"VLAN {vlan_id}", expected_name, f"renamed to {actual_name}", "DRIFT")

    return ("GS-04", f"VLAN {vlan_id}", expected_name, "missing", "DRIFT")

# 3. Polling paralel & inisialisasi file output (struktur Part 1 + header laporan Part 2)
def poll_device(dev, policy):
    dev_name = dev["name"]
    role = dev["role"]
    try:
        with ConnectHandler(**dev["netmiko"]) as conn:
            conn.enable()
            checks = [
                check_hostname(conn, dev_name, policy),
                check_syslog(conn, policy),
            ]
            if role == "router":
                checks.append(check_loopback(conn, policy))
            else:
                checks.append(check_vlan(conn, policy))
            return dev_name, checks, None
    except Exception as exc:
        return dev_name, [], str(exc)


def poll_all(devices, policy, max_workers=7):
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [pool.submit(poll_device, dev, policy) for dev in devices]
        return [f.result() for f in futures]


def ensure_csv_header(csv_path):
    if not os.path.exists(csv_path) or os.path.getsize(csv_path) == 0:
        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow([
                "timestamp", "cycle", "device", "code",
                "item", "expected", "actual", "status", "action"
            ])


def ensure_report_header(report_path, xyz):
    # Tambahan Part 2: buat header file laporan insiden jika belum ada
    if not os.path.exists(report_path) or os.path.getsize(report_path) == 0:
        with open(report_path, "w", encoding="utf-8") as f:
            f.write(f"# Incident Report - NAC-{xyz}\n\n")


# 4. Helper eksekusi Ansible & tulis laporan Part 2
def run_ansible(hosts, playbook=None, inventory=INVENTORY_FILE, timeout=300):
    target_playbook = playbook if playbook is not None else PLAYBOOK
    limit_arg = ",".join(sorted(set(hosts)))
    cmd = ["ansible-playbook", "-i", inventory, target_playbook, "--limit", limit_arg]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        recap = (
            proc.stdout.split("PLAY RECAP")[-1].strip()
            if "PLAY RECAP" in proc.stdout
            else proc.stderr.strip()
        )
        return proc.returncode, recap, limit_arg
    except subprocess.TimeoutExpired:
        return 124, "Ansible playbook timed out", limit_arg


def append_report(report_path, text):
    with open(report_path, "a", encoding="utf-8") as f:
        f.write(text + "\n")


# 5. Loop utama: polling Part 1 disambungkan dengan heal, escalate, recover & report Part 2
def main():
    policy = load_desired_state()
    devices = load_devices()
    xyz = str(policy["npm_xyz"])
    interval = int(policy["guardian"]["poll_interval"])
    max_attempts = int(policy["guardian"].get("max_heal_attempts", 3))

    csv_path = f"monitoring_log_{xyz}.csv"
    report_path = f"incident_report_{xyz}.md"

    ensure_csv_header(csv_path)
    ensure_report_header(report_path, xyz)

    incident = None
    incident_counter = 0
    prev_drifted_keys = set()

    dev_names = ", ".join(d["name"] for d in devices)
    print(f"[GUARDIAN-{xyz}] monitoring {dev_names} every {interval}s")

    cycle = 0
    try:
        while True:
            cycle += 1
            now_epoch = time.time()
            cycle_ts = datetime.fromtimestamp(now_epoch).strftime("%Y-%m-%d %H:%M:%S")
            print(f"[{cycle_ts}] === cycle {cycle} ===")

            t0 = time.time()
            results = poll_all(devices, policy, max_workers=len(devices) or 7)
            elapsed = time.time() - t0

            # Kumpulkan status per perangkat (bagian Part 1 dipertahankan, ditambah rekap drift/unreachable)
            drifted_rows = []
            drifted_devices = []
            unreachable_devices = []
            current_drifted_keys = set()

            for dev_name, checks, err in results:
                if err is not None:
                    unreachable_devices.append(dev_name)
                    print(f"  [UNREACHABLE] {dev_name}: {err}")
                    continue

                for code, item, expected, actual, status in checks:
                    key = (dev_name, code)
                    if status == "COMPLIANT":
                        print(f"  [OK]    {dev_name:<4} {code} {item}")
                    else:
                        current_drifted_keys.add(key)
                        drifted_rows.append((dev_name, code, item, expected, actual, status))
                        if dev_name not in drifted_devices:
                            drifted_devices.append(dev_name)
                        print(f"  [DRIFT] {dev_name:<4} {code} {item}: expected {expected}, actual {actual}")

            # Bagian Part 2: auto-heal via Ansible, eskalasi jika mentok, atau tutup insiden saat pulih
            row_actions = {}
            if drifted_rows:
                if incident is None:
                    incident_counter += 1
                    incident = {
                        "id": incident_counter,
                        "start_epoch": now_epoch,
                        "attempts": 0,
                        "escalated_reported": False,
                    }
                    lines = [
                        f"## Incident #{incident['id']} detected {cycle_ts}",
                        "| Device | Code | Item | Actual |",
                        "| --- | --- | --- | --- |",
                    ]
                    lines += [f"| {d} | {c} | {i} | {a} |" for d, c, i, _, a, _ in drifted_rows]
                    append_report(report_path, "\n".join(lines))

                if incident["attempts"] < max_attempts:
                    incident["attempts"] += 1
                    att = incident["attempts"]
                    print(f"  [AUTO-HEAL] attempt {att}/{max_attempts}: {PLAYBOOK} --limit {','.join(drifted_devices)}")
                    rc, recap, limit_str = run_ansible(drifted_devices, playbook=PLAYBOOK)
                    print(f"  exit code: {rc}\n{recap}")
                    append_report(
                        report_path,
                        f"### Remediation attempt {att}\n--limit {limit_str} exit {rc}\n```\n{recap}\n```",
                    )
                    for d, c, *_ in drifted_rows:
                        row_actions[(d, c)] = "TRIGGER_ANSIBLE"
                else:
                    print("  [ESCALATE] auto-heal limit reached, waiting for a human")
                    if not incident["escalated_reported"]:
                        append_report(
                            report_path,
                            f"### Escalation ({cycle_ts})\nStill drifting after {max_attempts} remediation attempts.",
                        )
                        incident["escalated_reported"] = True
                    for d, c, *_ in drifted_rows:
                        row_actions[(d, c)] = "ESCALATE_HUMAN"
            elif incident is not None and not unreachable_devices:
                ttr = max(0, round(now_epoch - incident["start_epoch"]))
                print(f"  [RECOVERED] incident #{incident['id']} closed, time to recover {ttr}s")
                append_report(
                    report_path,
                    f"### Verified recovered ({cycle_ts.split()[1]})\nTime to recover: {ttr} s after {incident['attempts']} attempt(s).",
                )
                for key in prev_drifted_keys:
                    row_actions[key] = "VERIFIED_RECOVERED"
                incident = None

            # Tulis hasil siklus ke CSV (kolom action kini terisi sesuai status Part 2)
            with open(csv_path, "a", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                for dev_name, checks, err in results:
                    if err is not None:
                        writer.writerow([
                            cycle_ts, cycle, dev_name, "CONN",
                            "ssh", "reachable", "UNREACHABLE", "UNREACHABLE", "NONE"
                        ])
                        continue

                    for code, item, expected, actual, status in checks:
                        action = row_actions.get((dev_name, code), "NONE")
                        writer.writerow([
                            cycle_ts, cycle, dev_name, code,
                            item, expected, actual, status, action
                        ])

            prev_drifted_keys = current_drifted_keys
            print(f"  polled {len(devices)} devices in {elapsed:.1f}s")
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\n[GUARDIAN] stopped by user.")


if __name__ == "__main__":
    main()
