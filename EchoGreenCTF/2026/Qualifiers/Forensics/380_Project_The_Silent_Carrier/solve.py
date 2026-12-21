"""Silent Carrier: correlate synthetic USB artefacts into an exfil timeline."""
import csv, re, pathlib

D = pathlib.Path(__file__).parent / "files"

def rows(name):
    return list(csv.DictReader(open(D / name, newline="")))

inv = rows("device_inventory.csv")
mounts = {r["serial"]: r for r in rows("mount_history.csv")}
acts = rows("file_activity.csv")
sess = {r["session_ref"]: r for r in rows("user_sessions.csv")}

def lnk_target(p):
    b = p.read_bytes()
    n = int.from_bytes(b[0x4C:0x4E], "little")
    return b[0x4E:0x4E + 2 * n].decode("utf-16le")

lnks = {p.name: lnk_target(p) for p in (D / "recent_files").glob("*.lnk")}
setup = {m[1]: m[0] for m in re.findall(r"^(\S+ \S+ PKT) >>> \[Device Install\] (.+)$",
                                       (D / "setupapi_log.txt").read_text(), re.M)}
deleted = dict(l.split("=", 1) for l in (D / "recycle_bin/deleted_file_metadata.txt").read_text().splitlines() if "=" in l)

# suspect: unknown ownership device that received the confidential file
copy = next(a for a in acts if a["activity"] == "COPY" and "Confidential" in a["source_path"])
dev = next(d for d in inv if d["serial"] == copy["device_serial"])
m = mounts[dev["serial"]]
s = sess[copy["session_ref"]]

print("Device      :", dev["device_id"], "| serial", dev["serial"], "|", dev["ownership"])
print("Install     :", setup[dev["device_id"]])
print("Mount       :", m["drive_letter"], m["volume_id"], m["connected"], "->", m["disconnected"])
print("LNK targets :", lnks)
print("User/session:", s["username"], s["session_ref"], s["start"], "->", s["end"])
timeline = [
    (setup[dev["device_id"]], "first install (setupapi/USBSTOR)"),
    (m["connected"], f"mounted {m['drive_letter']} {m['volume_id']}"),
    *[(a["timestamp"], f"{a['activity']} {a['source_path']} -> {a['destination_path']} ({a['user']}/{a['session_ref']})")
      for a in acts if a["device_serial"] == dev["serial"]],
    (deleted["DeletedAt"], f"deleted {deleted['OriginalPath']}"),
    (m["disconnected"], "device removed"),
]
for t, e in sorted(timeline):
    print(t, "|", e)
