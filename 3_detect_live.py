import subprocess
import joblib
import numpy as np
import pandas as pd

MODEL_PATH = "ids_rf_model.joblib"
INTERFACE = "lo"   # Captures accrpss loophack(lo), Wi-Fi & Ethernet

FEATURE_COLS = [
    "frame.time_delta",
    "ip.proto",
    "tcp.dstport",
    "udp.dstport",
    "frame.len",
    "tcp.flags"
]

def parse_hex_flag(val):
    val = val.strip()
    if not val:
        return 0
    return int(val.split(',')[0],16)

#def parse_float(val):
 #   val = val.strip()
#    return float(val) if val else 0.0

def parse_float(val):
    val = val.strip()
    if not val:
        return 0.0
    return float(val.split(",")[0].strip())


def build_tshark_cmd(interface):
    cmd = [
        "tshark",
        "-i", interface,
        "-l",              # Flush stdout after every packet (prevents pipe buffering lag)
        "-n",              # Disable DNS/port name resolution for speed & pure numbers
        "-f", "ip",        # Kernel-level BPF filter: ignore non-IP traffic (ARP, etc.)
        "-T", "fields",    # Output raw tab-separated fields
    ]
    for field in FEATURE_COLS:
        cmd.extend(["-e", field])
    return cmd

def main():
	print(f"[*] loafing trained model from {MODEL_PATH}..")
	model = joblib.load(MODEL_PATH)

	cmd = build_tshark_cmd(INTERFACE)
	print(f"[*] Starting live capture on {INTERFACE} (ctrl + c) => STOP")

	process = subprocess.Popen(
		cmd,
		stdout = subprocess.PIPE,
		stderr = subprocess.PIPE,
		text = True,
		bufsize = 1
	)

	total_packets = 0
	alert_counts = 0

	try:
		for line in process.stdout:
			parts = line.rstrip("\n").split("\t")
			if (len(parts) != len(FEATURE_COLS)):
				continue

			row = [
				parse_float(parts[0]),	# frame.time_delta
				parse_float(parts[1]),	# ip.proto
				parse_float(parts[2]),	# tcp.dstport
				parse_float(parts[3]),	# udp.dstport
				parse_float(parts[4]),	# frame.len
				parse_hex_flag(parts[5]),	# tcp.flags
			]

			X_live = pd.DataFrame([row],columns=FEATURE_COLS,dtype=np.float32)
			attack_prob = model.predict_proba(X_live)[0][1]

			total_packets += 1

			if attack_prob >= 0.70:
				alert_counts += 1
				proto = int(row[1])
				dst_port = int(row[2]) if proto ==6 else int(row[3])
				flags = int(row[5])
				length = int(row[4])
				print(
					f"[ALERT {alert_counts}] Scan signature detected | "
					f"Confidence: {attack_prob:.1%} | Proto: {proto} "
					f"DstPort: {dst_port} | Flags: {flags} | Len: {length}B"
				)

			elif total_packets % 100 == 0:
				print(f"[OK] processed {total_packets} packets ({alert_counts} alerts)...")
	except KeyboardInterrupt:
		print(f"\n[*] Stopping detector. Total packets: {total_packets} | Alerts: {alert_counts}")

	finally:
		process.terminate()
		process.wait()



if __name__ == "__main__":
		main()
























