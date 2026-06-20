def read_log_file(filename):
    with open(filename, "r") as file:
        lines = file.readlines()
    return lines


def analyze_logs(lines):
    failed_attempts = {}
    for line in lines:
        if "Failed password" in line:
            parts = line.split()
            ip = parts[10]
            if ip in failed_attempts:
                failed_attempts[ip] += 1
            else:
                failed_attempts[ip] = 1
    return failed_attempts


def final_report(failed_attempts, threshold=5):
    print("=======================================")
    print("     SSH BRUTE FORCE DETECTOR          ")
    print("=======================================")
    print("Scanning Log Files.......")
    print("========================================")
    suspicious_count = 0
    for ip, count in failed_attempts.items():
        if count >= threshold:
            print(f"[ALERT] {ip} has {count} failed login attempts.")
            suspicious_count += 1
        elif count >= 3:
            print(f"[WARNING] {ip} has {count} failed login attempts.")
        else:
            print(f"[SAFE] {ip} has {count} failed login attempts.")

    print("\n=======================================")
    print(f"TOTAL SUSPICIOUS IPs: {suspicious_count}")
    print("=======================================")


log_lines = read_log_file("auth.log")
failed_attempts = analyze_logs(log_lines)
final_report(failed_attempts)
